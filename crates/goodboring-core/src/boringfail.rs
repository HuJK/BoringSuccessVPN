use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use std::sync::Arc;
use thiserror::Error;

const MAX_ORIGIN_CERTIFICATES: usize = 16;
const MAX_ORIGIN_CHAIN_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum BoringfailError {
    #[error("failed to generate interception identity: {0}")]
    KeyGeneration(#[from] rcgen::Error),
    #[error("generated certificate has unexpected DER structure: {0}")]
    InvalidGeneratedDer(&'static str),
    #[error("origin certificate chain is empty")]
    EmptyOriginChain,
    #[error("origin certificate chain exceeds memory bound")]
    OriginChainTooLarge,
    #[error("failed to load interception private key: {0}")]
    PrivateKey(rustls::Error),
    #[error("failed to configure TLS: {0}")]
    Tls(rustls::Error),
}

/// A per-process interception identity. The private key never needs to be
/// persisted or installed as a trusted CA.
pub struct BoringfailIdentity {
    malformed_leaf: CertificateDer<'static>,
    private_key_pkcs8: Vec<u8>,
}

impl std::fmt::Debug for BoringfailIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoringfailIdentity")
            .field("malformed_leaf_bytes", &self.malformed_leaf.len())
            .finish_non_exhaustive()
    }
}

impl BoringfailIdentity {
    pub fn generate() -> Result<Self, BoringfailError> {
        let generated = generate_simple_self_signed(vec!["boringfail.invalid".to_owned()])?;
        let malformed_leaf = corrupt_validity_times(generated.cert.der().as_ref())?;
        Ok(Self {
            malformed_leaf: CertificateDer::from(malformed_leaf),
            private_key_pkcs8: generated.signing_key.serialize_der(),
        })
    }

    pub fn malformed_leaf(&self) -> &CertificateDer<'static> {
        &self.malformed_leaf
    }

    /// Builds a TLS server configuration that emits exactly
    /// `[malformed interception leaf, validated origin leaf, origin intermediates...]`.
    /// The origin chain must come from an already authenticated upstream session.
    pub fn server_config(
        &self,
        origin_chain: Vec<CertificateDer<'static>>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, BoringfailError> {
        if origin_chain.is_empty() {
            return Err(BoringfailError::EmptyOriginChain);
        }
        let chain_bytes = origin_chain.iter().try_fold(0usize, |total, certificate| {
            total.checked_add(certificate.len())
        });
        if origin_chain.len() > MAX_ORIGIN_CERTIFICATES
            || chain_bytes.is_none_or(|size| size > MAX_ORIGIN_CHAIN_BYTES)
        {
            return Err(BoringfailError::OriginChainTooLarge);
        }

        let provider = rustls::crypto::ring::default_provider();
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.private_key_pkcs8.clone()));
        let signing_key = provider
            .key_provider
            .load_private_key(private_key)
            .map_err(BoringfailError::PrivateKey)?;
        let mut chain = Vec::with_capacity(origin_chain.len() + 1);
        chain.push(self.malformed_leaf.clone());
        chain.extend(origin_chain);

        // CertifiedKey::from_der intentionally is not used: it parses the leaf
        // for key matching. We already generated this pair and must transmit
        // malformed DER unchanged for the controlled self-interception path.
        let certified_key = CertifiedKey::new(chain, signing_key);
        let resolver = SingleCertAndKey::from(certified_key);
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(BoringfailError::Tls)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = alpn_protocols;
        Ok(Arc::new(config))
    }
}

#[derive(Debug, Clone, Copy)]
struct DerElement {
    tag: u8,
    content_start: usize,
    content_end: usize,
    end: usize,
}

fn der_element(input: &[u8], start: usize) -> Result<DerElement, BoringfailError> {
    let tag = *input
        .get(start)
        .ok_or(BoringfailError::InvalidGeneratedDer("missing tag"))?;
    if tag & 0x1f == 0x1f {
        return Err(BoringfailError::InvalidGeneratedDer(
            "high-tag-number form is unsupported",
        ));
    }
    let first_length = *input
        .get(start + 1)
        .ok_or(BoringfailError::InvalidGeneratedDer("missing length"))?;
    let (content_start, content_len) = if first_length & 0x80 == 0 {
        (start + 2, first_length as usize)
    } else {
        let length_octets = (first_length & 0x7f) as usize;
        if length_octets == 0 || length_octets > 4 {
            return Err(BoringfailError::InvalidGeneratedDer(
                "indefinite or oversized length",
            ));
        }
        let length_start = start + 2;
        let length_end = length_start
            .checked_add(length_octets)
            .ok_or(BoringfailError::InvalidGeneratedDer("length overflow"))?;
        let bytes = input
            .get(length_start..length_end)
            .ok_or(BoringfailError::InvalidGeneratedDer("truncated length"))?;
        let length = bytes.iter().try_fold(0usize, |value, byte| {
            value.checked_mul(256)?.checked_add(*byte as usize)
        });
        (
            length_end,
            length.ok_or(BoringfailError::InvalidGeneratedDer("length overflow"))?,
        )
    };
    let content_end = content_start
        .checked_add(content_len)
        .ok_or(BoringfailError::InvalidGeneratedDer("content overflow"))?;
    if content_end > input.len() {
        return Err(BoringfailError::InvalidGeneratedDer("truncated content"));
    }
    Ok(DerElement {
        tag,
        content_start,
        content_end,
        end: content_end,
    })
}

fn expect_sequence(element: DerElement) -> Result<DerElement, BoringfailError> {
    if element.tag != 0x30 {
        return Err(BoringfailError::InvalidGeneratedDer("expected SEQUENCE"));
    }
    Ok(element)
}

/// Corrupt both validity values in place without changing any DER offsets.
/// The signature is intentionally no longer meaningful: full X.509 parsers
/// must reject the certificate, while the minimal TLS SPKI path can still find
/// the generated public key.
fn corrupt_validity_times(certificate: &[u8]) -> Result<Vec<u8>, BoringfailError> {
    let root = expect_sequence(der_element(certificate, 0)?)?;
    if root.end != certificate.len() {
        return Err(BoringfailError::InvalidGeneratedDer(
            "trailing certificate bytes",
        ));
    }
    let tbs = expect_sequence(der_element(certificate, root.content_start)?)?;
    let mut cursor = tbs.content_start;
    let first = der_element(certificate, cursor)?;
    if first.tag == 0xa0 {
        cursor = first.end; // optional explicit version
    }
    for field in ["serial", "signature algorithm", "issuer"] {
        let element = der_element(certificate, cursor)?;
        if element.content_start < tbs.content_start || element.end > tbs.content_end {
            return Err(BoringfailError::InvalidGeneratedDer(field));
        }
        cursor = element.end;
    }
    let validity = expect_sequence(der_element(certificate, cursor)?)?;
    if validity.end > tbs.content_end {
        return Err(BoringfailError::InvalidGeneratedDer("validity outside TBS"));
    }
    let not_before = der_element(certificate, validity.content_start)?;
    let not_after = der_element(certificate, not_before.end)?;
    for time in [not_before, not_after] {
        if !matches!(time.tag, 0x17 | 0x18)
            || time.content_start == time.content_end
            || time.end > validity.content_end
        {
            return Err(BoringfailError::InvalidGeneratedDer("invalid time field"));
        }
    }
    if not_after.end != validity.content_end {
        return Err(BoringfailError::InvalidGeneratedDer(
            "unexpected validity fields",
        ));
    }

    let mut corrupted = certificate.to_vec();
    for time in [not_before, not_after] {
        corrupted[time.content_start..time.content_end].fill(b'X');
    }
    Ok(corrupted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, RootCertStore};
    use x509_parser::prelude::*;

    fn spki_der(certificate: &[u8]) -> Vec<u8> {
        let root = der_element(certificate, 0).unwrap();
        let tbs = der_element(certificate, root.content_start).unwrap();
        let mut cursor = tbs.content_start;
        let first = der_element(certificate, cursor).unwrap();
        if first.tag == 0xa0 {
            cursor = first.end;
        }
        // serial, signature, issuer, validity, subject
        for _ in 0..5 {
            cursor = der_element(certificate, cursor).unwrap().end;
        }
        let spki = der_element(certificate, cursor).unwrap();
        certificate[cursor..spki.end].to_vec()
    }

    #[test]
    fn corruption_invalidates_x509_but_preserves_spki_and_lengths() {
        let generated = generate_simple_self_signed(vec!["boringfail.invalid".to_owned()]).unwrap();
        let original = generated.cert.der();
        let corrupted = corrupt_validity_times(original.as_ref()).unwrap();
        assert_eq!(corrupted.len(), original.len());
        assert!(parse_x509_certificate(original.as_ref()).is_ok());
        assert!(parse_x509_certificate(&corrupted).is_err());
        assert_eq!(spki_der(original.as_ref()), spki_der(&corrupted));
    }

    #[test]
    fn rustls_accepts_custom_resolver_with_malformed_raw_leaf() {
        let identity = BoringfailIdentity::generate().unwrap();
        let origin = generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        let config = identity
            .server_config(
                vec![origin.cert.der().clone()],
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )
            .unwrap();
        assert_eq!(
            config.alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn handshake_emits_malformed_der_and_normal_client_rejects_it() {
        let identity = BoringfailIdentity::generate().unwrap();
        let origin = generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        let server_config = identity
            .server_config(vec![origin.cert.der().clone()], Vec::new())
            .unwrap();
        // TLS 1.2 leaves the Certificate handshake message readable, allowing
        // this test to assert the exact malformed DER bytes were emitted.
        let client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        let mut server = rustls::ServerConnection::new(server_config).unwrap();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            rustls::pki_types::ServerName::try_from("example.com").unwrap(),
        )
        .unwrap();

        let mut client_bytes = Vec::new();
        client.write_tls(&mut client_bytes).unwrap();
        server.read_tls(&mut &client_bytes[..]).unwrap();
        server.process_new_packets().unwrap();
        let mut server_bytes = Vec::new();
        server.write_tls(&mut server_bytes).unwrap();
        assert!(
            server_bytes
                .windows(identity.malformed_leaf().len())
                .any(|window| window == identity.malformed_leaf().as_ref())
        );

        client.read_tls(&mut &server_bytes[..]).unwrap();
        assert!(
            client.process_new_packets().is_err(),
            "a normal WebPKI client must reject the malformed leaf"
        );
    }

    #[test]
    fn origin_chain_is_required() {
        let identity = BoringfailIdentity::generate().unwrap();
        assert!(matches!(
            identity.server_config(Vec::new(), Vec::new()),
            Err(BoringfailError::EmptyOriginChain)
        ));
    }
}
