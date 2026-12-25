use crate::engine::{PacketCallback, PacketWriter, TunnelConfig, TunnelHandle};
use crate::stats::TunnelStatsSnapshot;
use goodboring_core::policy::ProtectionMode;
use std::ffi::{CString, c_char, c_void};
use std::sync::Mutex;

/// Counters mirroring `TunnelStatsSnapshot`, laid out for the C ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GbvTunnelStats {
    pub tcp_intercepts: u64,
    pub tcp_local_rejections: u64,
    pub tcp_upstream_failures: u64,
    pub tcp_passthroughs: u64,
    pub tcp_drops: u64,
    pub udp_passthrough_datagrams: u64,
    pub udp_quic_blocked: u64,
    pub udp_dtls_blocked: u64,
}

impl From<TunnelStatsSnapshot> for GbvTunnelStats {
    fn from(value: TunnelStatsSnapshot) -> Self {
        Self {
            tcp_intercepts: value.tcp_intercepts,
            tcp_local_rejections: value.tcp_local_rejections,
            tcp_upstream_failures: value.tcp_upstream_failures,
            tcp_passthroughs: value.tcp_passthroughs,
            tcp_drops: value.tcp_drops,
            udp_passthrough_datagrams: value.udp_passthrough_datagrams,
            udp_quic_blocked: value.udp_quic_blocked,
            udp_dtls_blocked: value.udp_dtls_blocked,
        }
    }
}

static LAST_ERROR: Mutex<Option<CString>> = Mutex::new(None);

pub(crate) fn set_error(error: impl Into<String>) {
    let sanitized = error.into().replace('\0', " ");
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = CString::new(sanitized).ok();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gbv_tunnel_start(
    mode: u32,
    observe_only: bool,
    callback: Option<PacketCallback>,
    context: *mut c_void,
) -> *mut TunnelHandle {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(callback) = callback else {
            anyhow::bail!("packet callback is null");
        };
        let mode = match mode {
            0 => ProtectionMode::Strict,
            1 => ProtectionMode::Balanced,
            2 => ProtectionMode::Compatibility,
            _ => anyhow::bail!("unknown protection mode {mode}"),
        };
        let config = TunnelConfig {
            policy: goodboring_core::PolicyConfig {
                mode,
                observe_only,
                ..goodboring_core::PolicyConfig::default()
            },
            ..TunnelConfig::default()
        };
        // SAFETY: the C contract requires the provider to outlive the handle.
        let writer = unsafe { PacketWriter::new(callback, context) };
        TunnelHandle::start(config, writer)
    }));
    match result {
        Ok(Ok(handle)) => {
            set_error("");
            Box::into_raw(Box::new(handle))
        }
        Ok(Err(error)) => {
            set_error(format!("{error:#}"));
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error("Rust panic during tunnel startup");
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gbv_tunnel_input(
    handle: *mut TunnelHandle,
    bytes: *const u8,
    length: usize,
) -> i32 {
    if handle.is_null() || bytes.is_null() || length == 0 {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: the C caller supplies a live handle and readable byte range.
        let handle = unsafe { &*handle };
        let packet = unsafe { std::slice::from_raw_parts(bytes, length) };
        handle.input(packet)
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            set_error(format!("{error:#}"));
            -2
        }
        Err(_) => {
            set_error("Rust panic during packet input");
            -3
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gbv_tunnel_stop(handle: *mut TunnelHandle) {
    if handle.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: stop consumes exactly one live handle from gbv_tunnel_start.
        let mut handle = unsafe { Box::from_raw(handle) };
        handle.shutdown();
    }));
}

/// Returns bytes required including NUL. A larger buffer receives the message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gbv_tunnel_last_error(buffer: *mut c_char, capacity: usize) -> usize {
    let message = LAST_ERROR
        .lock()
        .ok()
        .and_then(|slot| {
            slot.as_ref()
                .map(|value| value.as_bytes_with_nul().to_vec())
        })
        .unwrap_or_default();
    if !buffer.is_null() && capacity > 0 && !message.is_empty() {
        let count = message.len().min(capacity);
        // SAFETY: caller supplies a writable range of `capacity` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(message.as_ptr().cast(), buffer, count);
            *buffer.add(count - 1) = 0;
        }
    }
    message.len()
}

/// Copies the current counters into `out`. Returns 0 on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gbv_tunnel_stats(
    handle: *mut TunnelHandle,
    out: *mut GbvTunnelStats,
) -> i32 {
    if handle.is_null() || out.is_null() {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: the caller supplies a live handle and writable output slot.
        let handle = unsafe { &*handle };
        unsafe {
            *out = handle.stats_snapshot().into();
        }
    }));
    if result.is_ok() { 0 } else { -2 }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn ignore_packet(_context: *mut c_void, _bytes: *const u8, _length: usize) {}

    #[test]
    fn ffi_engine_starts_accepts_raw_ip_and_stops() {
        unsafe {
            let handle = gbv_tunnel_start(0, true, Some(ignore_packet), std::ptr::null_mut());
            assert!(!handle.is_null());
            let packet = [0x45u8; 20];
            assert_eq!(gbv_tunnel_input(handle, packet.as_ptr(), packet.len()), 0);
            assert_eq!(gbv_tunnel_input(handle, packet.as_ptr(), 3), -2);
            let mut stats = GbvTunnelStats::default();
            assert_eq!(gbv_tunnel_stats(handle, &mut stats), 0);
            assert_eq!(stats, GbvTunnelStats::default());
            assert_eq!(gbv_tunnel_stats(handle, std::ptr::null_mut()), -1);
            gbv_tunnel_stop(handle);
        }
    }

    extern "C" fn collect_packet(context: *mut c_void, bytes: *const u8, length: usize) {
        let sender = unsafe { &*(context as *const std::sync::mpsc::Sender<Vec<u8>>) };
        let packet = unsafe { std::slice::from_raw_parts(bytes, length) };
        let _ = sender.send(packet.to_vec());
    }

    #[test]
    fn tcp_syn_produces_syn_ack_through_packet_callback() {
        let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
        let context = Box::into_raw(Box::new(sender));
        unsafe {
            let handle = gbv_tunnel_start(0, true, Some(collect_packet), context.cast());
            assert!(!handle.is_null());
            let syn = ipv4_tcp_syn();
            assert_eq!(gbv_tunnel_input(handle, syn.as_ptr(), syn.len()), 0);
            let response = receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("smoltcp SYN-ACK callback");
            assert_eq!(response[0] >> 4, 4);
            let header_len = ((response[0] & 0x0f) as usize) * 4;
            assert_eq!(response[9], 6);
            assert_eq!(response[header_len + 13] & 0x12, 0x12);
            gbv_tunnel_stop(handle);
            drop(Box::from_raw(context));
        }
    }

    fn ipv4_tcp_syn() -> Vec<u8> {
        let source = [198, 18, 0, 2];
        let destination = [93, 184, 216, 34];
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&1u32.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x02;
        packet[34..36].copy_from_slice(&65535u16.to_be_bytes());

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&packet[20..40]);
        let tcp_checksum = checksum(&pseudo);
        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());
        let ip_checksum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        packet
    }

    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        if let Some(byte) = remainder.first() {
            sum += (*byte as u32) << 8;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn null_callback_fails_startup() {
        unsafe {
            let handle = gbv_tunnel_start(0, false, None, std::ptr::null_mut());
            assert!(handle.is_null());
            let mut buffer = [0i8; 128];
            assert!(gbv_tunnel_last_error(buffer.as_mut_ptr(), buffer.len()) > 1);
        }
    }
}
