use crate::fragment::FragmentReassembler;
use crate::intercept::Interceptor;
use crate::stats::{TunnelStats, TunnelStatsSnapshot};
use anyhow::{Context, Result};
use futures::{SinkExt, StreamExt};
use goodboring_core::upstream::{TrustOptions, strict_client_config};
use goodboring_core::{Action, FlowPolicy, PolicyConfig};
use netstack_smoltcp::StackBuilder;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;

const INPUT_QUEUE_PACKETS: usize = 256;
const MAX_UDP_SESSIONS: usize = 64;
const MAX_UDP_DATAGRAM: usize = 65_535;
type UdpMsg = (Vec<u8>, SocketAddr, SocketAddr);

pub type PacketCallback = extern "C" fn(*mut c_void, *const u8, usize);

#[derive(Clone)]
pub struct PacketWriter {
    callback: PacketCallback,
    context: usize,
}

// The caller guarantees the Swift provider remains alive until tunnel_stop
// joins the engine thread. No Objective-C object is dereferenced by Rust.
unsafe impl Send for PacketWriter {}
unsafe impl Sync for PacketWriter {}

impl PacketWriter {
    /// # Safety
    /// `context` must remain valid until the returned engine has stopped.
    pub unsafe fn new(callback: PacketCallback, context: *mut c_void) -> Self {
        Self {
            callback,
            context: context as usize,
        }
    }

    pub fn write(&self, packet: &[u8]) {
        (self.callback)(self.context as *mut c_void, packet.as_ptr(), packet.len());
    }
}

#[derive(Debug)]
pub struct TunnelConfig {
    pub policy: PolicyConfig,
    pub max_tcp_connections: usize,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            policy: PolicyConfig::default(),
            max_tcp_connections: 32,
        }
    }
}

pub struct TunnelHandle {
    input: mpsc::Sender<Vec<u8>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    stats: Arc<TunnelStats>,
}

impl TunnelHandle {
    pub fn start(config: TunnelConfig, writer: PacketWriter) -> Result<Self> {
        if config.max_tcp_connections == 0 || config.max_tcp_connections > 64 {
            anyhow::bail!("max_tcp_connections must be between 1 and 64");
        }
        let (input, input_rx) = mpsc::channel(INPUT_QUEUE_PACKETS);
        let (stop, stop_rx) = oneshot::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let stats = Arc::new(TunnelStats::default());
        let engine_stats = Arc::clone(&stats);
        let thread = std::thread::Builder::new()
            .name("goodboring-engine".to_owned())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!("runtime: {error}")));
                        return;
                    }
                };
                let result = runtime.block_on(run_engine(
                    config,
                    writer,
                    input_rx,
                    stop_rx,
                    ready_tx,
                    engine_stats,
                ));
                if let Err(error) = result {
                    crate::ffi::set_error(format!("{error:#}"));
                    tracing::error!(error = %format!("{error:#}"), "tunnel engine stopped");
                }
            })
            .context("failed to spawn engine thread")?;
        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                input,
                stop: Some(stop),
                thread: Some(thread),
                stats,
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                anyhow::bail!(error)
            }
            Err(error) => {
                let _ = stop.send(());
                let _ = thread.join();
                anyhow::bail!("engine startup failed: {error}")
            }
        }
    }

    pub fn input(&self, packet: &[u8]) -> Result<()> {
        if !valid_ip_packet(packet) {
            anyhow::bail!("invalid raw IP packet");
        }
        self.input
            .try_send(packet.to_vec())
            .map_err(|error| anyhow::anyhow!("input queue rejected packet: {error}"))
    }

    pub fn stats_snapshot(&self) -> TunnelStatsSnapshot {
        self.stats.snapshot()
    }

    pub fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn valid_ip_packet(packet: &[u8]) -> bool {
    if packet.len() > 65_575 {
        return false;
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.len() >= 20,
        Some(6) => packet.len() >= 40,
        _ => false,
    }
}

async fn run_engine(
    config: TunnelConfig,
    writer: PacketWriter,
    mut input_rx: mpsc::Receiver<Vec<u8>>,
    mut stop_rx: oneshot::Receiver<()>,
    ready_tx: std::sync::mpsc::SyncSender<std::result::Result<(), String>>,
    stats: Arc<TunnelStats>,
) -> Result<()> {
    let (allow_quic, allow_dtls) = {
        let policy = FlowPolicy::new(config.policy.clone());
        (
            matches!(policy.evaluate_quic(), Action::PassThrough(_)),
            matches!(policy.evaluate_dtls(), Action::PassThrough(_)),
        )
    };
    let upstream =
        strict_client_config(TrustOptions::default()).map_err(|error| anyhow::anyhow!(error))?;
    let interceptor = Arc::new(Interceptor::new(
        upstream,
        FlowPolicy::new(config.policy),
        Arc::clone(&stats),
    ));
    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(false)
        .stack_buffer_size(128)
        .tcp_buffer_size(64)
        .udp_buffer_size(64)
        .tcp_recv_buffer_size(32 * 1024)
        .tcp_send_buffer_size(32 * 1024)
        .mtu(1500)
        .build()
        .context("failed to build smoltcp stack")?;
    let (mut stack_sink, mut stack_stream) = stack.split();
    let mut tasks = JoinSet::<Result<()>>::new();
    if let Some(runner) = runner {
        tasks.spawn(async move { runner.await.map_err(anyhow::Error::new) });
    }

    tasks.spawn(async move {
        let mut fragments = FragmentReassembler::default();
        while let Some(packet) = input_rx.recv().await {
            match fragments.push(packet) {
                Ok(Some(packet)) => stack_sink.send(packet).await?,
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(%error, "fragment dropped");
                }
            }
        }
        Ok(())
    });
    tasks.spawn(async move {
        while let Some(packet) = stack_stream.next().await {
            writer.write(&packet?);
        }
        Ok(())
    });

    let semaphore = Arc::new(Semaphore::new(config.max_tcp_connections));
    let mut tcp_listener = tcp_listener.context("TCP listener missing")?;
    let tcp_interceptor = interceptor.clone();
    let tcp_semaphore = semaphore.clone();
    tasks.spawn(async move {
        while let Some((stream, _local, remote)) = tcp_listener.next().await {
            let permit = tcp_semaphore.clone().acquire_owned().await?;
            let interceptor = tcp_interceptor.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = interceptor.handle(stream, remote).await {
                    tracing::debug!(%remote, error = %format!("{error:#}"), "TCP flow closed");
                }
            });
        }
        Ok(())
    });
    tasks.spawn(handle_udp(
        udp_socket.context("UDP socket missing")?,
        allow_quic,
        allow_dtls,
        stats,
    ));

    let _ = ready_tx.send(Ok(()));
    let result = tokio::select! {
        _ = &mut stop_rx => Ok(()),
        Some(result) = tasks.join_next() => {
            result.context("engine task panicked")?
        }
    };
    tasks.abort_all();
    result
}

async fn handle_udp(
    socket: netstack_smoltcp::UdpSocket,
    allow_quic: bool,
    allow_dtls: bool,
    stats: Arc<TunnelStats>,
) -> Result<()> {
    let (mut read, mut write) = socket.split();
    let mut sessions = HashMap::new();
    let mut blocked_flows = HashSet::new();
    let mut tasks = JoinSet::new();
    let (responses, mut response_rx) = mpsc::channel::<UdpMsg>(128);

    loop {
        tokio::select! {
            message = read.next() => {
                let Some((data, local, remote)) = message else { return Ok(()); };
                let key = (local, remote);
                if blocked_flows.contains(&key) {
                    continue;
                }
                if let Some(candidate) = handshake_candidate(&data) {
                    let allowed = match candidate {
                        UdpHandshakeCandidate::Quic => allow_quic,
                        UdpHandshakeCandidate::Dtls => allow_dtls,
                    };
                    if !allowed {
                        match candidate {
                            UdpHandshakeCandidate::Quic => stats.inc_udp_quic_blocked(),
                            UdpHandshakeCandidate::Dtls => stats.inc_udp_dtls_blocked(),
                        }
                        // Re-check every packet so STUN/RTP cannot whitelist a
                        // later DTLS hello on the same flow.
                        blocked_flows.insert(key);
                        sessions.remove(&key);
                        continue;
                    }
                }
                let stale = sessions.get(&key).is_some_and(|sender: &mpsc::Sender<Vec<u8>>| sender.is_closed());
                if stale {
                    sessions.remove(&key);
                }
                if !sessions.contains_key(&key) {
                    if sessions.len() >= MAX_UDP_SESSIONS {
                        continue;
                    }
                    let (outbound, outbound_rx) = mpsc::channel(32);
                    let response = responses.clone();
                    tasks.spawn(udp_session(outbound_rx, response, local, remote));
                    sessions.insert(key, outbound);
                }
                if let Some(sender) = sessions.get(&key)
                    && sender.try_send(data).is_ok()
                {
                    stats.inc_udp_passthrough();
                }
            }
            Some(message) = response_rx.recv() => {
                let (_, remote, local) = &message;
                if !blocked_flows.contains(&(*local, *remote)) {
                    write.send(message).await?;
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                result.context("UDP task panicked")?;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpHandshakeCandidate {
    Quic,
    Dtls,
}

fn handshake_candidate(data: &[u8]) -> Option<UdpHandshakeCandidate> {
    if data.len() >= 5 && data[0] & 0x80 != 0 {
        let version = u32::from_be_bytes(data[1..5].try_into().unwrap());
        if matches!(
            version,
            0x0000_0001 | 0x6b33_43cf | 0xff00_0001..=0xff00_0022
        ) {
            return Some(UdpHandshakeCandidate::Quic);
        }
        // Future/unknown QUIC versions are candidates only at the RFC client
        // Initial minimum datagram size, avoiding broad long-header blocking.
        if data.len() >= 1200 {
            return Some(UdpHandshakeCandidate::Quic);
        }
    }

    // Conservative DTLS 1.0/1.2 (and 1.3 legacy-version) opening record:
    // handshake content type + legacy version + epoch zero. Fingerprinting and
    // handshake-type validation belong to the next classification stage.
    if data.len() >= 5
        && data[0] == 0x16
        && matches!([data[1], data[2]], [0xfe, 0xff] | [0xfe, 0xfd])
        && data[3] == 0
        && data[4] == 0
    {
        Some(UdpHandshakeCandidate::Dtls)
    } else {
        None
    }
}

async fn udp_session(
    mut outbound: mpsc::Receiver<Vec<u8>>,
    responses: mpsc::Sender<UdpMsg>,
    local: SocketAddr,
    remote: SocketAddr,
) {
    let bind = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else {
        return;
    };
    if socket.connect(remote).await.is_err() {
        return;
    }
    let mut incoming = vec![0u8; MAX_UDP_DATAGRAM];
    loop {
        tokio::select! {
            message = outbound.recv() => {
                let Some(data) = message else { return; };
                if socket.send(&data).await.is_err() {
                    return;
                }
            }
            result = socket.recv(&mut incoming) => {
                let Ok(count) = result else { return; };
                if responses
                    .send((incoming[..count].to_vec(), remote, local))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires loopback UDP sockets"]
    async fn udp_session_relays_both_directions() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = server.local_addr().unwrap();
        let local = SocketAddr::new("198.18.0.2".parse().unwrap(), 12345);
        tokio::spawn(async move {
            let mut buffer = [0u8; 32];
            let (count, peer) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..count], b"ping");
            server.send_to(b"pong", peer).await.unwrap();
        });
        let (outbound, outbound_rx) = mpsc::channel(4);
        let (responses, mut response_rx) = mpsc::channel(4);
        let task = tokio::spawn(udp_session(outbound_rx, responses, local, remote));
        outbound.send(b"ping".to_vec()).await.unwrap();
        let (data, source, destination) =
            tokio::time::timeout(Duration::from_secs(2), response_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(data, b"pong");
        assert_eq!(source, remote);
        assert_eq!(destination, local);
        drop(outbound);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[test]
    fn udp_candidates_are_detected_per_packet() {
        assert_eq!(handshake_candidate(&[0x00; 32]), None); // STUN
        assert_eq!(handshake_candidate(&[0x80; 32]), None); // RTP: version zero
        assert_eq!(handshake_candidate(&[0x04; 32]), None); // WireGuard

        let mut quic_v1 = vec![0u8; 1200];
        quic_v1[0] = 0x80; // Long Header; fixed bit/type are not allowlisted.
        quic_v1[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        assert_eq!(
            handshake_candidate(&quic_v1),
            Some(UdpHandshakeCandidate::Quic)
        );
        quic_v1[0] |= 0x20;
        assert_eq!(
            handshake_candidate(&quic_v1),
            Some(UdpHandshakeCandidate::Quic)
        );

        let mut quic_v2 = vec![0u8; 1200];
        quic_v2[0] = 0xd0;
        quic_v2[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
        assert_eq!(
            handshake_candidate(&quic_v2),
            Some(UdpHandshakeCandidate::Quic)
        );

        let mut draft = vec![0u8; 1200];
        draft[0] = 0xc0;
        draft[1..5].copy_from_slice(&0xff00_0022u32.to_be_bytes());
        assert_eq!(
            handshake_candidate(&draft),
            Some(UdpHandshakeCandidate::Quic)
        );

        let mut unknown_quic = vec![0u8; 32];
        unknown_quic[0] = 0x80;
        unknown_quic[1..5].copy_from_slice(&0xabcd_ef01u32.to_be_bytes());
        assert_eq!(handshake_candidate(&unknown_quic), None);
        unknown_quic.resize(1200, 0);
        assert_eq!(
            handshake_candidate(&unknown_quic),
            Some(UdpHandshakeCandidate::Quic)
        );

        let mut dtls = vec![0u8; 5];
        dtls.copy_from_slice(&[0x16, 0xfe, 0xfd, 0, 0]);
        assert_eq!(
            handshake_candidate(&dtls),
            Some(UdpHandshakeCandidate::Dtls)
        );
        dtls[4] = 1;
        assert_eq!(handshake_candidate(&dtls), None);
        dtls.copy_from_slice(&[0x16, 0xfe, 0xff, 0, 0]);
        assert_eq!(
            handshake_candidate(&dtls),
            Some(UdpHandshakeCandidate::Dtls)
        );
    }

    #[test]
    fn raw_packet_validation_rejects_non_ip() {
        assert!(!valid_ip_packet(b"GET / HTTP/1.1"));
        assert!(!valid_ip_packet(&vec![0x45; 65_576]));
        assert!(valid_ip_packet(&[0x45; 20]));
        assert!(valid_ip_packet(&[0x60; 40]));
        assert!(!valid_ip_packet(&[0x60; 20]));
    }
}
