use crate::stats::TunnelStats;
use anyhow::{Context, Result, bail};
use goodboring_core::boringfail::BoringfailIdentity;
use goodboring_core::policy::{Action, Destination, FlowPolicy, UpstreamValidation};
use goodboring_core::tls12::{Tls12Inspection, Tls12Inspector};
use goodboring_core::upstream::server_name;
use goodboring_core::{ClientHello, ClientHelloDecoder, PassThroughReason};
use rustls::ClientConfig;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::debug;

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) struct Interceptor {
    identity: BoringfailIdentity,
    upstream_config: Arc<ClientConfig>,
    policy: Mutex<FlowPolicy>,
    stats: Arc<TunnelStats>,
}

impl Interceptor {
    pub(crate) fn new(
        upstream_config: Arc<ClientConfig>,
        policy: FlowPolicy,
        stats: Arc<TunnelStats>,
    ) -> Self {
        Self {
            identity: BoringfailIdentity::generate().expect("generate interception identity"),
            upstream_config,
            policy: Mutex::new(policy),
            stats,
        }
    }

    pub(crate) async fn handle<S>(&self, mut client: S, original: SocketAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (hello, encoded) = match read_client_hello(&mut client).await {
            Ok(value) => value,
            Err((error, buffered, non_tls)) => {
                let action = if non_tls {
                    self.policy.lock().await.evaluate_non_tls()
                } else {
                    self.policy.lock().await.evaluate_unknown_tcp()
                };
                return match action {
                    Action::PassThrough(reason) => {
                        self.stats.inc_tcp_passthrough();
                        self.passthrough(client, original, buffered, reason).await
                    }
                    _ => {
                        self.stats.inc_tcp_drop();
                        bail!("unrecognized TCP blocked: {error}")
                    }
                };
            }
        };

        let host = hello
            .server_name
            .clone()
            .unwrap_or_else(|| original.ip().to_string());
        let destination = Destination::new(host, original.port())?;
        let action = self.policy.lock().await.evaluate_tcp(&destination, &hello);
        match action {
            Action::PassThrough(reason) => {
                self.stats.inc_tcp_passthrough();
                self.passthrough(client, original, encoded, reason).await
            }
            Action::Drop(reason) => {
                self.stats.inc_tcp_drop();
                bail!("policy dropped TLS: {reason:?}")
            }
            Action::Intercept => {
                if hello.has_encrypted_client_hello {
                    let action = self.policy.lock().await.evaluate_unsupported_tls();
                    return match action {
                        Action::PassThrough(reason) => {
                            self.stats.inc_tcp_passthrough();
                            self.passthrough(client, original, encoded, reason).await
                        }
                        _ => {
                            self.stats.inc_tcp_drop();
                            bail!("ECH blocked by Strict policy")
                        }
                    };
                }
                self.intercept(client, original, destination, hello, encoded)
                    .await
            }
        }
    }

    async fn passthrough<S>(
        &self,
        mut client: S,
        original: SocketAddr,
        buffered: Vec<u8>,
        reason: PassThroughReason,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        debug!(%original, ?reason, "passing flow through");
        let inspect = matches!(
            reason,
            PassThroughReason::Manual(_)
                | PassThroughReason::LearnedRejectedUnprotected
                | PassThroughReason::UnsupportedUnprotected
        );
        let mut upstream = connect_tcp(original).await?;
        upstream.write_all(&buffered).await?;
        if inspect {
            inspect_tls12_upstream(&mut upstream, &mut client).await?;
        }
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }

    async fn intercept<S>(
        &self,
        client: S,
        original: SocketAddr,
        destination: Destination,
        hello: ClientHello,
        encoded: Vec<u8>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut config = (*self.upstream_config).clone();
        config.alpn_protocols = hello.alpn.clone();
        let socket = connect_tcp(original).await?;
        let connector = TlsConnector::from(Arc::new(config));
        let name = server_name(&destination.host)?;
        let upstream = match timeout(UPSTREAM_TIMEOUT, connector.connect(name, socket)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                self.policy
                    .lock()
                    .await
                    .note_upstream_validation_failed(&destination, &hello);
                self.stats.inc_tcp_upstream_failure();
                bail!("upstream validation failed; never passthrough: {error}");
            }
            Err(_) => {
                self.policy
                    .lock()
                    .await
                    .note_upstream_validation_failed(&destination, &hello);
                self.stats.inc_tcp_upstream_failure();
                bail!("upstream TLS timeout; never passthrough");
            }
        };
        let origin_chain = upstream
            .get_ref()
            .1
            .peer_certificates()
            .unwrap_or_default()
            .to_vec();
        if origin_chain.is_empty() {
            self.stats.inc_tcp_drop();
            bail!("validated upstream presented no certificates");
        }

        let server_config = self
            .identity
            .server_config(origin_chain, hello.alpn.clone())?;
        let replay = PrefixedStream::new(client, encoded);
        let mut downstream = match timeout(
            UPSTREAM_TIMEOUT,
            TlsAcceptor::from(server_config).accept(replay),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                if is_certificate_rejection(&error) {
                    self.stats.inc_tcp_local_rejection();
                    self.policy.lock().await.note_client_rejected(
                        &destination,
                        &hello,
                        UpstreamValidation::Succeeded,
                    );
                } else {
                    self.stats.inc_tcp_drop();
                }
                bail!("local TLS rejected: {error}");
            }
            Err(_) => {
                self.stats.inc_tcp_drop();
                bail!("local TLS timeout; no learning")
            }
        };
        self.policy
            .lock()
            .await
            .note_mitm_succeeded(&destination, &hello);
        self.stats.inc_tcp_intercept();
        let mut upstream = upstream;
        tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await?;
        Ok(())
    }
}

async fn inspect_tls12_upstream<S>(upstream: &mut TcpStream, client: &mut S) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut inspector = Tls12Inspector::default();
    timeout(UPSTREAM_TIMEOUT, async {
        let mut buffer = [0u8; 4096];
        loop {
            let count = upstream.read(&mut buffer).await?;
            if count == 0 {
                bail!("EOF before passive TLS inspection completed");
            }
            match inspector.push(&buffer[..count])? {
                Tls12Inspection::Pending => {}
                Tls12Inspection::Valid => {
                    client.write_all(inspector.buffered_bytes()).await?;
                    return Ok(());
                }
                Tls12Inspection::UnsupportedVersion => {
                    // The caller already authorized passthrough. TLS 1.3 cannot
                    // be passively inspected, but no stronger claim is made.
                    client.write_all(inspector.buffered_bytes()).await?;
                    return Ok(());
                }
            }
        }
    })
    .await
    .context("passive TLS inspection timeout")?
}

async fn connect_tcp(address: SocketAddr) -> Result<TcpStream> {
    timeout(UPSTREAM_TIMEOUT, TcpStream::connect(address))
        .await
        .context("upstream TCP timeout")?
        .context("upstream TCP failed")
}

async fn read_client_hello<S>(
    stream: &mut S,
) -> std::result::Result<(ClientHello, Vec<u8>), (anyhow::Error, Vec<u8>, bool)>
where
    S: AsyncRead + Unpin,
{
    let mut decoder = ClientHelloDecoder::default();
    let result = timeout(HELLO_TIMEOUT, async {
        let mut buffer = [0u8; 4096];
        loop {
            let count = stream
                .read(&mut buffer)
                .await
                .map_err(|error| (anyhow::Error::new(error), false))?;
            if count == 0 {
                return Err((anyhow::anyhow!("EOF before ClientHello"), false));
            }
            match decoder.push(&buffer[..count]) {
                Ok(Some(hello)) => return Ok((hello, decoder.buffered_bytes().to_vec())),
                Ok(None) => {}
                Err(error) => {
                    let non_tls = matches!(error, goodboring_core::ClientHelloError::NotHandshake);
                    return Err((anyhow::Error::new(error), non_tls));
                }
            }
        }
    })
    .await;
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err((error, non_tls))) => Err((error, decoder.buffered_bytes().to_vec(), non_tls)),
        Err(_) => Err((
            anyhow::anyhow!("ClientHello timeout"),
            decoder.buffered_bytes().to_vec(),
            false,
        )),
    }
}

fn is_certificate_rejection(error: &io::Error) -> bool {
    use rustls::{AlertDescription, Error};
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .is_some_and(|error| {
            matches!(
                error,
                Error::AlertReceived(
                    AlertDescription::DecodeError
                        | AlertDescription::BadCertificate
                        | AlertDescription::UnsupportedCertificate
                        | AlertDescription::CertificateUnknown
                )
            )
        })
}

struct PrefixedStream<S> {
    inner: S,
    prefix: io::Cursor<Vec<u8>>,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix: io::Cursor::new(prefix),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let position = self.prefix.position() as usize;
        let length = self.prefix.get_ref().len();
        if position < length {
            let count = (length - position).min(buffer.remaining());
            let end = position + count;
            let bytes = self.prefix.get_ref()[position..end].to_vec();
            buffer.put_slice(&bytes);
            self.prefix.set_position(end as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
