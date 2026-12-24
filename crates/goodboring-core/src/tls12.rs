use thiserror::Error;
use x509_parser::prelude::parse_x509_certificate;

const MAX_BUFFERED_HANDSHAKE: usize = 1024 * 1024;
const MAX_TLS_RECORD: usize = 16 * 1024 + 2048;
const MAX_CERTIFICATES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls12Inspection {
    Pending,
    Valid,
    /// The server negotiated a version whose Certificate is encrypted (or is
    /// otherwise outside this passive inspector). The caller applies policy.
    UnsupportedVersion,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Tls12InspectError {
    #[error("passive TLS handshake buffer exceeded its limit")]
    TooLarge,
    #[error("invalid TLS record")]
    InvalidRecord,
    #[error("unexpected handshake message: {0}")]
    UnexpectedHandshake(u8),
    #[error("malformed ServerHello")]
    InvalidServerHello,
    #[error("invalid or empty server certificate chain")]
    InvalidCertificate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    ServerHello,
    Certificate,
    Complete,
}

/// Incremental, read-only TLS server-handshake inspector. Input bytes remain
/// available so the caller can release them to the client only after a valid
/// TLS 1.2 Certificate message has been parsed.
#[derive(Debug)]
pub struct Tls12Inspector {
    raw: Vec<u8>,
    record_offset: usize,
    handshake: Vec<u8>,
    state: State,
    verdict: Tls12Inspection,
}

impl Default for Tls12Inspector {
    fn default() -> Self {
        Self {
            raw: Vec::with_capacity(8192),
            record_offset: 0,
            handshake: Vec::new(),
            state: State::ServerHello,
            verdict: Tls12Inspection::Pending,
        }
    }
}

impl Tls12Inspector {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Tls12Inspection, Tls12InspectError> {
        if self.state == State::Complete {
            return if self.raw.len().saturating_add(bytes.len()) > MAX_BUFFERED_HANDSHAKE {
                Err(Tls12InspectError::TooLarge)
            } else {
                self.raw.extend_from_slice(bytes);
                Ok(self.verdict)
            };
        }
        if self.raw.len().saturating_add(bytes.len()) > MAX_BUFFERED_HANDSHAKE {
            return Err(Tls12InspectError::TooLarge);
        }
        self.raw.extend_from_slice(bytes);

        loop {
            if self.raw.len().saturating_sub(self.record_offset) < 5 {
                break;
            }
            let header = &self.raw[self.record_offset..self.record_offset + 5];
            if header[0] != 22 {
                return Err(Tls12InspectError::InvalidRecord);
            }
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            if length == 0 || length > MAX_TLS_RECORD {
                return Err(Tls12InspectError::InvalidRecord);
            }
            let end = self.record_offset + 5 + length;
            if self.raw.len() < end {
                break;
            }
            self.handshake
                .extend_from_slice(&self.raw[self.record_offset + 5..end]);
            self.record_offset = end;
            let inspection = self.process_handshakes()?;
            if inspection != Tls12Inspection::Pending {
                self.verdict = inspection;
                return Ok(inspection);
            }
            if self.state == State::Complete {
                break;
            }
        }
        Ok(Tls12Inspection::Pending)
    }

    pub fn buffered_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn process_handshakes(&mut self) -> Result<Tls12Inspection, Tls12InspectError> {
        loop {
            if self.handshake.len() < 4 {
                return Ok(Tls12Inspection::Pending);
            }
            let length = ((self.handshake[1] as usize) << 16)
                | ((self.handshake[2] as usize) << 8)
                | self.handshake[3] as usize;
            let end = 4 + length;
            if self.handshake.len() < end {
                return Ok(Tls12Inspection::Pending);
            }
            let message_type = self.handshake[0];
            let body = self.handshake[4..end].to_vec();
            self.handshake.drain(..end);
            match self.state {
                State::ServerHello => {
                    if message_type != 2 {
                        return Err(Tls12InspectError::UnexpectedHandshake(message_type));
                    }
                    match parse_server_version(&body)? {
                        0x0303 => self.state = State::Certificate,
                        0x0304 => {
                            self.state = State::Complete;
                            return Ok(Tls12Inspection::UnsupportedVersion);
                        }
                        _ => return Err(Tls12InspectError::InvalidServerHello),
                    }
                }
                State::Certificate => {
                    if message_type != 11 {
                        return Err(Tls12InspectError::UnexpectedHandshake(message_type));
                    }
                    validate_certificate_list(&body)?;
                    self.state = State::Complete;
                    return Ok(Tls12Inspection::Valid);
                }
                State::Complete => return Ok(Tls12Inspection::Valid),
            }
        }
    }

    pub fn finish_state(&self) -> Tls12Inspection {
        self.verdict
    }
}

fn parse_server_version(body: &[u8]) -> Result<u16, Tls12InspectError> {
    if body.len() < 38 {
        return Err(Tls12InspectError::InvalidServerHello);
    }
    let legacy = u16::from_be_bytes([body[0], body[1]]);
    let session_len = body[34] as usize;
    let mut offset = 35usize
        .checked_add(session_len)
        .ok_or(Tls12InspectError::InvalidServerHello)?;
    if offset + 3 > body.len() {
        return Err(Tls12InspectError::InvalidServerHello);
    }
    offset += 2; // cipher suite
    offset += 1; // compression
    if offset == body.len() {
        return Ok(legacy);
    }
    if offset + 2 > body.len() {
        return Err(Tls12InspectError::InvalidServerHello);
    }
    let extensions_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    if offset + extensions_len != body.len() {
        return Err(Tls12InspectError::InvalidServerHello);
    }
    let end = offset + extensions_len;
    while offset < end {
        if offset + 4 > end {
            return Err(Tls12InspectError::InvalidServerHello);
        }
        let extension = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let length = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        if offset + length > end {
            return Err(Tls12InspectError::InvalidServerHello);
        }
        if extension == 0x002b {
            if length != 2 {
                return Err(Tls12InspectError::InvalidServerHello);
            }
            return Ok(u16::from_be_bytes([body[offset], body[offset + 1]]));
        }
        offset += length;
    }
    Ok(legacy)
}

fn validate_certificate_list(body: &[u8]) -> Result<(), Tls12InspectError> {
    if body.len() < 3 {
        return Err(Tls12InspectError::InvalidCertificate);
    }
    let list_len = ((body[0] as usize) << 16) | ((body[1] as usize) << 8) | body[2] as usize;
    if list_len == 0 || list_len + 3 != body.len() {
        return Err(Tls12InspectError::InvalidCertificate);
    }
    let mut offset = 3usize;
    let mut count = 0usize;
    while offset < body.len() {
        if offset + 3 > body.len() || count >= MAX_CERTIFICATES {
            return Err(Tls12InspectError::InvalidCertificate);
        }
        let length = ((body[offset] as usize) << 16)
            | ((body[offset + 1] as usize) << 8)
            | body[offset + 2] as usize;
        offset += 3;
        if length == 0 || offset + length > body.len() {
            return Err(Tls12InspectError::InvalidCertificate);
        }
        let certificate = &body[offset..offset + length];
        let (remaining, _) = parse_x509_certificate(certificate)
            .map_err(|_| Tls12InspectError::InvalidCertificate)?;
        if !remaining.is_empty() {
            return Err(Tls12InspectError::InvalidCertificate);
        }
        count += 1;
        offset += length;
    }
    if count == 0 {
        Err(Tls12InspectError::InvalidCertificate)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boringfail::BoringfailIdentity;
    use rcgen::generate_simple_self_signed;

    fn handshake(message_type: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![message_type];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(body);
        message
    }

    fn server_hello(tls13: bool) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02fu16.to_be_bytes());
        body.push(0);
        if tls13 {
            body.extend_from_slice(&6u16.to_be_bytes());
            body.extend_from_slice(&0x002bu16.to_be_bytes());
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&0x0304u16.to_be_bytes());
        } else {
            body.extend_from_slice(&0u16.to_be_bytes());
        }
        handshake(2, &body)
    }

    fn certificate_message(certificates: &[Vec<u8>]) -> Vec<u8> {
        let mut list = Vec::new();
        for certificate in certificates {
            list.extend_from_slice(&(certificate.len() as u32).to_be_bytes()[1..]);
            list.extend_from_slice(certificate);
        }
        let mut body = (list.len() as u32).to_be_bytes()[1..].to_vec();
        body.extend_from_slice(&list);
        handshake(11, &body)
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 0x03, 0x03];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    #[test]
    fn valid_tls12_certificate_passes_when_fragmented() {
        let certificate = generate_simple_self_signed(vec!["example.com".to_owned()])
            .unwrap()
            .cert
            .der()
            .as_ref()
            .to_vec();
        let mut messages = server_hello(false);
        messages.extend(certificate_message(&[certificate]));
        let mut inspector = Tls12Inspector::default();
        // Split across two TLS records as well as arbitrary pushes.
        let split = messages.len() / 2;
        let first = record(&messages[..split]);
        let second = record(&messages[split..]);
        let mut result = Tls12Inspection::Pending;
        for byte in first.iter().chain(second.iter()) {
            result = inspector.push(&[*byte]).unwrap();
            if result != Tls12Inspection::Pending {
                break;
            }
        }
        assert_eq!(result, Tls12Inspection::Valid);
    }

    #[test]
    fn malformed_boringfail_leaf_is_rejected() {
        let identity = BoringfailIdentity::generate().unwrap();
        let mut messages = server_hello(false);
        messages.extend(certificate_message(&[identity
            .malformed_leaf()
            .as_ref()
            .to_vec()]));
        let bytes = record(&messages);
        let mut inspector = Tls12Inspector::default();
        let mut error = None;
        for chunk in bytes.chunks(19) {
            if let Err(value) = inspector.push(chunk) {
                error = Some(value);
                break;
            }
        }
        assert_eq!(error, Some(Tls12InspectError::InvalidCertificate));
    }

    #[test]
    fn tls13_is_handed_back_to_policy() {
        let bytes = record(&server_hello(true));
        let mut inspector = Tls12Inspector::default();
        assert_eq!(
            inspector.push(&bytes).unwrap(),
            Tls12Inspection::UnsupportedVersion
        );
        assert_eq!(
            inspector.finish_state(),
            Tls12Inspection::UnsupportedVersion
        );
    }
}
