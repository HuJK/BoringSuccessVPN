use std::sync::atomic::{AtomicU64, Ordering};

/// Bounded, allocation-free counters for diagnosing tunnel behaviour on device.
#[derive(Debug, Default)]
pub struct TunnelStats {
    tcp_intercepts: AtomicU64,
    tcp_local_rejections: AtomicU64,
    tcp_upstream_failures: AtomicU64,
    tcp_passthroughs: AtomicU64,
    tcp_drops: AtomicU64,
    udp_passthrough_datagrams: AtomicU64,
    udp_quic_blocked: AtomicU64,
    udp_dtls_blocked: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelStatsSnapshot {
    pub tcp_intercepts: u64,
    pub tcp_local_rejections: u64,
    pub tcp_upstream_failures: u64,
    pub tcp_passthroughs: u64,
    pub tcp_drops: u64,
    pub udp_passthrough_datagrams: u64,
    pub udp_quic_blocked: u64,
    pub udp_dtls_blocked: u64,
}

impl TunnelStats {
    pub fn snapshot(&self) -> TunnelStatsSnapshot {
        TunnelStatsSnapshot {
            tcp_intercepts: self.tcp_intercepts.load(Ordering::Relaxed),
            tcp_local_rejections: self.tcp_local_rejections.load(Ordering::Relaxed),
            tcp_upstream_failures: self.tcp_upstream_failures.load(Ordering::Relaxed),
            tcp_passthroughs: self.tcp_passthroughs.load(Ordering::Relaxed),
            tcp_drops: self.tcp_drops.load(Ordering::Relaxed),
            udp_passthrough_datagrams: self.udp_passthrough_datagrams.load(Ordering::Relaxed),
            udp_quic_blocked: self.udp_quic_blocked.load(Ordering::Relaxed),
            udp_dtls_blocked: self.udp_dtls_blocked.load(Ordering::Relaxed),
        }
    }

    pub fn inc_tcp_intercept(&self) {
        self.tcp_intercepts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tcp_local_rejection(&self) {
        self.tcp_local_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tcp_upstream_failure(&self) {
        self.tcp_upstream_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tcp_passthrough(&self) {
        self.tcp_passthroughs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tcp_drop(&self) {
        self.tcp_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_udp_passthrough(&self) {
        self.udp_passthrough_datagrams
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_udp_quic_blocked(&self) {
        self.udp_quic_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_udp_dtls_blocked(&self) {
        self.udp_dtls_blocked.fetch_add(1, Ordering::Relaxed);
    }
}
