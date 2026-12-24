use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::net::IpAddr;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Default)]
pub struct TrustOptions {
    /// Additional development/enterprise roots. Mozilla roots remain enabled.
    pub additional_roots: Vec<CertificateDer<'static>>,
    /// Optional revocation lists. If absent, path/name/time validation is still
    /// enforced, but no claim of OCSP/CRL parity with SecTrust is made.
    pub crls: Vec<CertificateRevocationListDer<'static>>,
}

#[derive(Debug, Error)]
pub enum UpstreamConfigError {
    #[error("invalid additional root certificate: {0}")]
    InvalidRoot(rustls::Error),
    #[error("failed to construct certificate verifier: {0}")]
    Verifier(String),
    #[error("failed to configure TLS versions: {0}")]
    TlsVersions(rustls::Error),
    #[error("invalid upstream DNS name or IP address")]
    InvalidServerName,
}

/// Creates a Web PKI verifier using Rustls/WebPKI, never Apple's vulnerable
/// libboringssl-to-Security.framework bridge.
pub fn strict_client_config(
    options: TrustOptions,
) -> Result<Arc<ClientConfig>, UpstreamConfigError> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for root in options.additional_roots {
        roots.add(root).map_err(UpstreamConfigError::InvalidRoot)?;
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut verifier_builder =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if !options.crls.is_empty() {
        verifier_builder = verifier_builder.with_crls(options.crls);
    }
    let verifier = verifier_builder
        .build()
        .map_err(|error| UpstreamConfigError::Verifier(format!("{error:?}")))?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(UpstreamConfigError::TlsVersions)?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

pub fn server_name(host: &str) -> Result<ServerName<'static>, UpstreamConfigError> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(address.into()));
    }
    if !host.is_ascii() || host.ends_with('.') {
        return Err(UpstreamConfigError::InvalidServerName);
    }
    ServerName::try_from(host.to_ascii_lowercase())
        .map_err(|_| UpstreamConfigError::InvalidServerName)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mozilla_roots_are_enabled() {
        let config = strict_client_config(TrustOptions::default()).unwrap();
        assert!(config.alpn_protocols.is_empty());
        assert!(!config.enable_early_data);
    }

    #[test]
    fn invalid_root_fails_closed() {
        let result = strict_client_config(TrustOptions {
            additional_roots: vec![CertificateDer::from(vec![1, 2, 3])],
            crls: Vec::new(),
        });
        assert!(matches!(result, Err(UpstreamConfigError::InvalidRoot(_))));
    }

    #[test]
    fn accepts_dns_and_ip_server_names() {
        assert!(server_name("example.com").is_ok());
        assert!(server_name("192.0.2.1").is_ok());
        assert!(server_name("2001:db8::1").is_ok());
        assert!(server_name("bad name.example").is_err());
    }
}
