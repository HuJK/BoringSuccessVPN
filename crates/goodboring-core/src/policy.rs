use crate::ClientHello;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::time::{Duration, SystemTime};
use thiserror::Error;

pub const DEFAULT_BYPASS_CACHE_CAPACITY: usize = 128;
pub const DEFAULT_LEARNING_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionMode {
    Strict,
    Balanced,
    Compatibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsStackClass {
    AppleSystem,
    KnownThirdParty,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintRule {
    /// Exact JA4 measured on a named OS/library version. Do not infer a family
    /// merely from "not looking like Apple".
    pub ja4: String,
    pub class: TlsStackClass,
    pub name: String,
    pub measured_on: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownFlowAction {
    Drop,
    PassThrough,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassRule {
    pub host: String,
    pub port: u16,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub mode: ProtectionMode,
    /// Classification and learning only: no self-interception is attempted.
    pub observe_only: bool,
    pub unknown_tcp: UnknownFlowAction,
    pub allow_quic_passthrough: bool,
    /// Explicit administrator choice for rejected Apple/unknown fingerprints.
    pub allow_client_rejection_bypass: bool,
    pub manual_bypass: Vec<BypassRule>,
    pub fingerprints: Vec<FingerprintRule>,
    pub bypass_cache_capacity: NonZeroUsize,
    pub learning_ttl: Duration,
    /// Any change clears all learning and successful-MITM state.
    pub os_version: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: ProtectionMode::Strict,
            observe_only: false,
            unknown_tcp: UnknownFlowAction::Drop,
            allow_quic_passthrough: false,
            allow_client_rejection_bypass: false,
            manual_bypass: Vec::new(),
            fingerprints: Vec::new(),
            bypass_cache_capacity: NonZeroUsize::new(DEFAULT_BYPASS_CACHE_CAPACITY).unwrap(),
            learning_ttl: DEFAULT_LEARNING_TTL,
            os_version: "unknown".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    pub host: String,
    pub port: u16,
}

impl Destination {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, PolicyError> {
        let host = host.into().to_ascii_lowercase();
        if port == 0 {
            return Err(PolicyError::InvalidDestination);
        }
        let valid_ip = host.parse::<std::net::IpAddr>().is_ok();
        let valid_dns = !host.is_empty()
            && host.len() <= 253
            && host.is_ascii()
            && !host.starts_with('.')
            && !host.ends_with('.')
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        if !valid_ip && !valid_dns {
            return Err(PolicyError::InvalidDestination);
        }
        Ok(Self { host, port })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BypassKey {
    pub sni: String,
    pub ja4: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamValidation {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Intercept,
    Drop(DropReason),
    PassThrough(PassThroughReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    UnknownTcp,
    UnsupportedTls,
    Quic,
    DtlsHandshake,
    UpstreamValidationFailed,
    ClientRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassThroughReason {
    Manual(String),
    KnownThirdParty,
    LearnedThirdParty,
    LearnedRejectedUnprotected,
    NonTls,
    UnknownTcpCompatibility,
    KnownThirdPartyQuic,
    QuicCompatibility,
    DtlsUnprotected,
    UnsupportedUnprotected,
    Observation,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid destination")]
    InvalidDestination,
}

#[derive(Debug, Clone)]
struct LearningRecord {
    expires_at: SystemTime,
    third_party: bool,
}

/// JA4 is a heuristic, not an application identity. Every exact fingerprint
/// rule must come from a measured OS/library matrix; no rules ship by default.
#[derive(Debug)]
pub struct FlowPolicy {
    config: PolicyConfig,
    learned: LruCache<BypassKey, LearningRecord>,
    successful_mitm: LruCache<BypassKey, ()>,
}

impl FlowPolicy {
    pub fn new(config: PolicyConfig) -> Self {
        let capacity = config.bypass_cache_capacity;
        Self {
            config,
            learned: LruCache::new(capacity),
            successful_mitm: LruCache::new(capacity),
        }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn update_os_version(&mut self, version: &str) {
        if self.config.os_version != version {
            self.config.os_version = version.to_owned();
            self.learned.clear();
            self.successful_mitm.clear();
        }
    }

    pub fn classify(&self, ja4: &str) -> TlsStackClass {
        self.config
            .fingerprints
            .iter()
            .find(|rule| rule.ja4 == ja4)
            .map_or(TlsStackClass::Unknown, |rule| rule.class)
    }

    pub fn evaluate_tcp(&mut self, destination: &Destination, hello: &ClientHello) -> Action {
        self.evaluate_tcp_at(destination, hello, SystemTime::now())
    }

    fn evaluate_tcp_at(
        &mut self,
        destination: &Destination,
        hello: &ClientHello,
        now: SystemTime,
    ) -> Action {
        if let Some(rule) = self.manual_rule(destination) {
            return Action::PassThrough(PassThroughReason::Manual(rule.reason.clone()));
        }
        if self.config.observe_only {
            return Action::PassThrough(PassThroughReason::Observation);
        }
        let key = self.key(destination, hello);
        if self.successful_mitm.contains(&key) {
            return Action::Intercept;
        }
        let class = self.classify(&hello.ja4);
        if class == TlsStackClass::KnownThirdParty {
            return Action::PassThrough(PassThroughReason::KnownThirdParty);
        }
        if let Some(record) = self.learned.get(&key).cloned() {
            if record.expires_at > now {
                return Action::PassThrough(if record.third_party {
                    PassThroughReason::LearnedThirdParty
                } else {
                    PassThroughReason::LearnedRejectedUnprotected
                });
            }
            self.learned.pop(&key);
        }
        Action::Intercept
    }

    /// Recognized non-TLS traffic is not affected by this TLS validation CVE.
    /// This is intentionally separate from malformed/unknown TLS handling.
    pub fn evaluate_non_tls(&self) -> Action {
        Action::PassThrough(PassThroughReason::NonTls)
    }

    pub fn evaluate_unknown_tcp(&self) -> Action {
        if self.config.observe_only {
            return Action::PassThrough(PassThroughReason::Observation);
        }
        match self.config.unknown_tcp {
            UnknownFlowAction::Drop => Action::Drop(DropReason::UnknownTcp),
            UnknownFlowAction::PassThrough => {
                Action::PassThrough(PassThroughReason::UnknownTcpCompatibility)
            }
        }
    }

    pub fn evaluate_unsupported_tls(&self) -> Action {
        if self.config.observe_only {
            return Action::PassThrough(PassThroughReason::Observation);
        }
        match self.config.mode {
            ProtectionMode::Strict => Action::Drop(DropReason::UnsupportedTls),
            ProtectionMode::Balanced | ProtectionMode::Compatibility => {
                Action::PassThrough(PassThroughReason::UnsupportedUnprotected)
            }
        }
    }

    pub fn evaluate_quic(&self) -> Action {
        self.evaluate_quic_class(TlsStackClass::Unknown)
    }

    pub fn evaluate_quic_class(&self, class: TlsStackClass) -> Action {
        if self.config.observe_only {
            return Action::PassThrough(PassThroughReason::Observation);
        }
        if class == TlsStackClass::KnownThirdParty {
            return Action::PassThrough(PassThroughReason::KnownThirdPartyQuic);
        }
        if self.config.allow_quic_passthrough || self.config.mode == ProtectionMode::Compatibility {
            Action::PassThrough(PassThroughReason::QuicCompatibility)
        } else {
            Action::Drop(DropReason::Quic)
        }
    }

    /// DTLS is commonly used by real-time media where forcing TCP fallback is
    /// impossible. Balanced keeps connectivity but explicitly leaves it outside
    /// the mitigation until passive DTLS certificate inspection exists.
    pub fn evaluate_dtls(&self) -> Action {
        if self.config.observe_only {
            return Action::PassThrough(PassThroughReason::Observation);
        }
        if self.config.allow_quic_passthrough
            || matches!(
                self.config.mode,
                ProtectionMode::Balanced | ProtectionMode::Compatibility
            )
        {
            Action::PassThrough(PassThroughReason::DtlsUnprotected)
        } else {
            Action::Drop(DropReason::DtlsHandshake)
        }
    }

    /// Only the proxy's certificate-alert path should call this. EOF, timeout,
    /// and upstream failures are not learning signals.
    pub fn note_client_rejected(
        &mut self,
        destination: &Destination,
        hello: &ClientHello,
        upstream: UpstreamValidation,
    ) -> Action {
        self.note_client_rejected_at(destination, hello, upstream, SystemTime::now())
    }

    fn note_client_rejected_at(
        &mut self,
        destination: &Destination,
        hello: &ClientHello,
        upstream: UpstreamValidation,
        now: SystemTime,
    ) -> Action {
        if upstream != UpstreamValidation::Succeeded {
            return Action::Drop(DropReason::UpstreamValidationFailed);
        }
        let key = self.key(destination, hello);
        if self.successful_mitm.contains(&key) {
            return Action::Drop(DropReason::ClientRejected);
        }
        let class = self.classify(&hello.ja4);
        let should_learn = class == TlsStackClass::KnownThirdParty
            || self.config.allow_client_rejection_bypass
            || self.config.mode != ProtectionMode::Strict;
        if !should_learn {
            return Action::Drop(DropReason::ClientRejected);
        }
        self.learned.put(
            key,
            LearningRecord {
                expires_at: now + self.config.learning_ttl,
                third_party: class == TlsStackClass::KnownThirdParty,
            },
        );
        Action::Drop(DropReason::ClientRejected)
    }

    pub fn note_mitm_succeeded(&mut self, destination: &Destination, hello: &ClientHello) {
        let key = self.key(destination, hello);
        self.learned.pop(&key);
        self.successful_mitm.put(key, ());
    }

    pub fn note_upstream_validation_failed(
        &mut self,
        destination: &Destination,
        hello: &ClientHello,
    ) -> Action {
        self.learned.pop(&self.key(destination, hello));
        Action::Drop(DropReason::UpstreamValidationFailed)
    }

    pub fn cached_bypass_count(&self) -> usize {
        self.learned.len()
    }

    pub fn successful_mitm_count(&self) -> usize {
        self.successful_mitm.len()
    }

    fn key(&self, destination: &Destination, hello: &ClientHello) -> BypassKey {
        BypassKey {
            sni: hello
                .server_name
                .clone()
                .unwrap_or_else(|| destination.host.clone()),
            ja4: hello.ja4.clone(),
        }
    }

    fn manual_rule(&self, destination: &Destination) -> Option<&BypassRule> {
        self.config.manual_bypass.iter().find(|rule| {
            rule.port == destination.port && rule.host.eq_ignore_ascii_case(&destination.host)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(ja4: &str) -> ClientHello {
        ClientHello {
            server_name: Some("example.com".to_owned()),
            alpn: vec![b"h2".to_vec()],
            ja4: ja4.to_owned(),
            has_encrypted_client_hello: false,
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301],
            extensions: vec![0],
        }
    }

    fn third_party_rule() -> FingerprintRule {
        FingerprintRule {
            ja4: "client-a".to_owned(),
            class: TlsStackClass::KnownThirdParty,
            name: "measured test OpenSSL".to_owned(),
            measured_on: "test fixture only".to_owned(),
        }
    }

    #[test]
    fn modes_apply_the_transport_matrix() {
        let strict = FlowPolicy::new(PolicyConfig::default());
        assert_eq!(
            strict.evaluate_non_tls(),
            Action::PassThrough(PassThroughReason::NonTls)
        );
        assert_eq!(
            strict.evaluate_unknown_tcp(),
            Action::Drop(DropReason::UnknownTcp)
        );
        assert_eq!(strict.evaluate_quic(), Action::Drop(DropReason::Quic));
        assert_eq!(
            strict.evaluate_unsupported_tls(),
            Action::Drop(DropReason::UnsupportedTls)
        );

        let balanced = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            ..PolicyConfig::default()
        });
        assert!(matches!(
            balanced.evaluate_unsupported_tls(),
            Action::PassThrough(_)
        ));
        assert_eq!(balanced.evaluate_quic(), Action::Drop(DropReason::Quic));
        assert!(matches!(balanced.evaluate_dtls(), Action::PassThrough(_)));

        let compatible = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Compatibility,
            ..PolicyConfig::default()
        });
        assert!(matches!(compatible.evaluate_quic(), Action::PassThrough(_)));
        assert!(matches!(compatible.evaluate_dtls(), Action::PassThrough(_)));
    }

    #[test]
    fn measured_third_party_fingerprints_pass_without_mitm() {
        let policy = FlowPolicy::new(PolicyConfig {
            fingerprints: vec![third_party_rule()],
            ..PolicyConfig::default()
        });
        assert_eq!(policy.classify("client-a"), TlsStackClass::KnownThirdParty);
        assert!(matches!(
            policy.evaluate_quic_class(TlsStackClass::KnownThirdParty),
            Action::PassThrough(PassThroughReason::KnownThirdPartyQuic)
        ));
        let mut policy = policy;
        assert_eq!(
            policy.evaluate_tcp(
                &Destination::new("example.com", 443).unwrap(),
                &hello("client-a")
            ),
            Action::PassThrough(PassThroughReason::KnownThirdParty)
        );
    }

    #[test]
    fn upstream_failure_never_creates_a_bypass() {
        let mut policy = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            ..PolicyConfig::default()
        });
        let destination = Destination::new("example.com", 443).unwrap();
        let hello = hello("client-a");
        assert_eq!(
            policy.note_client_rejected(&destination, &hello, UpstreamValidation::Failed),
            Action::Drop(DropReason::UpstreamValidationFailed)
        );
        assert_eq!(policy.cached_bypass_count(), 0);
        assert_eq!(policy.evaluate_tcp(&destination, &hello), Action::Intercept);
    }

    #[test]
    fn learning_is_scoped_to_sni_and_ja4() {
        let mut policy = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            ..PolicyConfig::default()
        });
        let destination = Destination::new("192.0.2.1", 443).unwrap();
        let custom_tls = hello("client-a");
        let apple_tls = hello("client-b");
        policy.note_client_rejected(&destination, &custom_tls, UpstreamValidation::Succeeded);
        assert!(matches!(
            policy.evaluate_tcp(&destination, &custom_tls),
            Action::PassThrough(_)
        ));
        assert_eq!(
            policy.evaluate_tcp(&destination, &apple_tls),
            Action::Intercept
        );
        let mut other_sni = custom_tls.clone();
        other_sni.server_name = Some("other.example".to_owned());
        assert_eq!(
            policy.evaluate_tcp(&destination, &other_sni),
            Action::Intercept
        );
    }

    #[test]
    fn strict_requires_explicit_choice_for_unknown_rejection() {
        let mut strict = FlowPolicy::new(PolicyConfig::default());
        let destination = Destination::new("example.com", 443).unwrap();
        let hello = hello("unknown");
        strict.note_client_rejected(&destination, &hello, UpstreamValidation::Succeeded);
        assert_eq!(strict.cached_bypass_count(), 0);

        let mut explicit = FlowPolicy::new(PolicyConfig {
            allow_client_rejection_bypass: true,
            ..PolicyConfig::default()
        });
        explicit.note_client_rejected(&destination, &hello, UpstreamValidation::Succeeded);
        assert_eq!(explicit.cached_bypass_count(), 1);
    }

    #[test]
    fn learning_expires_and_os_updates_clear_it() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let destination = Destination::new("example.com", 443).unwrap();
        let hello = hello("client-a");
        let mut policy = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            ..PolicyConfig::default()
        });
        policy.note_client_rejected_at(&destination, &hello, UpstreamValidation::Succeeded, now);
        assert!(matches!(
            policy.evaluate_tcp_at(&destination, &hello, now),
            Action::PassThrough(_)
        ));
        assert_eq!(
            policy.evaluate_tcp_at(
                &destination,
                &hello,
                now + DEFAULT_LEARNING_TTL + Duration::from_secs(1)
            ),
            Action::Intercept
        );

        policy.note_client_rejected_at(&destination, &hello, UpstreamValidation::Succeeded, now);
        policy.update_os_version("iOS 18.7.13");
        assert_eq!(policy.cached_bypass_count(), 0);
    }

    #[test]
    fn successful_mitm_never_automatically_downgrades() {
        let mut policy = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            ..PolicyConfig::default()
        });
        let destination = Destination::new("example.com", 443).unwrap();
        let hello = hello("client-a");
        policy.note_mitm_succeeded(&destination, &hello);
        policy.note_client_rejected(&destination, &hello, UpstreamValidation::Succeeded);
        assert_eq!(policy.cached_bypass_count(), 0);
        assert_eq!(policy.evaluate_tcp(&destination, &hello), Action::Intercept);

        let mut known = FlowPolicy::new(PolicyConfig {
            mode: ProtectionMode::Balanced,
            fingerprints: vec![third_party_rule()],
            ..PolicyConfig::default()
        });
        known.note_mitm_succeeded(&destination, &hello);
        assert_eq!(known.evaluate_tcp(&destination, &hello), Action::Intercept);
    }

    #[test]
    fn manual_mtls_bypass_is_exact_host_and_port() {
        let mut policy = FlowPolicy::new(PolicyConfig {
            manual_bypass: vec![BypassRule {
                host: "mdm.example".to_owned(),
                port: 443,
                reason: "mTLS".to_owned(),
            }],
            ..PolicyConfig::default()
        });
        let mut hello = hello("client-a");
        hello.server_name = Some("mdm.example".to_owned());
        assert!(matches!(
            policy.evaluate_tcp(&Destination::new("MDM.example", 443).unwrap(), &hello),
            Action::PassThrough(PassThroughReason::Manual(_))
        ));
        assert_eq!(
            policy.evaluate_tcp(&Destination::new("sub.mdm.example", 443).unwrap(), &hello),
            Action::Intercept
        );
    }

    #[test]
    fn observation_mode_never_intercepts() {
        let mut policy = FlowPolicy::new(PolicyConfig {
            observe_only: true,
            ..PolicyConfig::default()
        });
        assert_eq!(
            policy.evaluate_tcp(
                &Destination::new("example.com", 443).unwrap(),
                &hello("unknown")
            ),
            Action::PassThrough(PassThroughReason::Observation)
        );
        assert_eq!(
            policy.evaluate_unknown_tcp(),
            Action::PassThrough(PassThroughReason::Observation)
        );
        assert_eq!(
            policy.evaluate_unsupported_tls(),
            Action::PassThrough(PassThroughReason::Observation)
        );
        assert_eq!(
            policy.evaluate_quic_class(TlsStackClass::KnownThirdParty),
            Action::PassThrough(PassThroughReason::Observation)
        );
        assert_eq!(
            policy.evaluate_dtls(),
            Action::PassThrough(PassThroughReason::Observation)
        );
    }
}
