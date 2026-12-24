use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use thiserror::Error;

const DEFAULT_MAX_BUFFER: usize = 64 * 1024;
const MAX_TLS_CIPHERTEXT_RECORD: usize = 16 * 1024 + 2048;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClientHelloError {
    #[error("TLS input exceeds the configured memory bound")]
    TooLarge,
    #[error("TLS record is not a handshake record")]
    NotHandshake,
    #[error("TLS record has an invalid length")]
    InvalidRecordLength,
    #[error("first TLS handshake message is not ClientHello")]
    NotClientHello,
    #[error("malformed ClientHello: {0}")]
    Malformed(&'static str),
    #[error("SNI is not a valid ASCII DNS name")]
    InvalidServerName,
    #[error("ClientHello decoder was used after completion")]
    AlreadyComplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub ja4: String,
    pub has_encrypted_client_hello: bool,
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
}

/// Incrementally collects TLS records containing exactly one initial ClientHello.
/// The original bytes remain available for replay into a TLS server connection.
#[derive(Debug)]
pub struct ClientHelloDecoder {
    buffer: Vec<u8>,
    max_buffer: usize,
    complete: bool,
}

impl Default for ClientHelloDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BUFFER)
    }
}

impl ClientHelloDecoder {
    pub fn new(max_buffer: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(max_buffer.min(4096)),
            max_buffer,
            complete: false,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<ClientHello>, ClientHelloError> {
        if self.complete {
            return Err(ClientHelloError::AlreadyComplete);
        }
        if self.buffer.len().saturating_add(bytes.len()) > self.max_buffer {
            return Err(ClientHelloError::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        match parse_records(&self.buffer)? {
            ParseStatus::Incomplete => Ok(None),
            ParseStatus::Complete(hello) => {
                self.complete = true;
                Ok(Some(hello))
            }
        }
    }

    pub fn buffered_bytes(&self) -> &[u8] {
        &self.buffer
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

enum ParseStatus {
    Incomplete,
    Complete(ClientHello),
}

fn parse_records(input: &[u8]) -> Result<ParseStatus, ClientHelloError> {
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut expected_handshake_len = None;

    loop {
        if input.len().saturating_sub(offset) < 5 {
            return Ok(ParseStatus::Incomplete);
        }
        if input[offset] != 22 {
            return Err(ClientHelloError::NotHandshake);
        }
        let record_len = u16::from_be_bytes([input[offset + 3], input[offset + 4]]) as usize;
        if record_len == 0 || record_len > MAX_TLS_CIPHERTEXT_RECORD {
            return Err(ClientHelloError::InvalidRecordLength);
        }
        let end = offset
            .checked_add(5 + record_len)
            .ok_or(ClientHelloError::TooLarge)?;
        if input.len() < end {
            return Ok(ParseStatus::Incomplete);
        }
        handshake.extend_from_slice(&input[offset + 5..end]);
        if handshake.len() > DEFAULT_MAX_BUFFER {
            return Err(ClientHelloError::TooLarge);
        }
        offset = end;

        if expected_handshake_len.is_none() && handshake.len() >= 4 {
            if handshake[0] != 1 {
                return Err(ClientHelloError::NotClientHello);
            }
            let body_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            expected_handshake_len = Some(4 + body_len);
        }
        if let Some(expected) = expected_handshake_len
            && handshake.len() >= expected
        {
            let hello = parse_handshake(&handshake[..expected])?;
            return Ok(ParseStatus::Complete(hello));
        }
    }
}

struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ClientHelloError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ClientHelloError::Malformed("length overflow"))?;
        let value = self
            .input
            .get(self.offset..end)
            .ok_or(ClientHelloError::Malformed("truncated field"))?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ClientHelloError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ClientHelloError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn is_empty(&self) -> bool {
        self.offset == self.input.len()
    }
}

fn parse_handshake(input: &[u8]) -> Result<ClientHello, ClientHelloError> {
    if input.len() < 4 || input[0] != 1 {
        return Err(ClientHelloError::NotClientHello);
    }
    let declared = ((input[1] as usize) << 16) | ((input[2] as usize) << 8) | input[3] as usize;
    if declared != input.len() - 4 {
        return Err(ClientHelloError::Malformed("handshake length mismatch"));
    }

    let mut cursor = Cursor::new(&input[4..]);
    let legacy_version = cursor.u16()?;
    cursor.take(32)?; // random
    let session_id_len = cursor.u8()? as usize;
    cursor.take(session_id_len)?;

    let cipher_bytes = cursor.u16()? as usize;
    if cipher_bytes == 0 || !cipher_bytes.is_multiple_of(2) {
        return Err(ClientHelloError::Malformed("invalid cipher suite vector"));
    }
    let mut cipher_cursor = Cursor::new(cursor.take(cipher_bytes)?);
    let mut ciphers = Vec::new();
    while !cipher_cursor.is_empty() {
        let value = cipher_cursor.u16()?;
        if !is_grease(value) {
            ciphers.push(value);
        }
    }

    let compression_len = cursor.u8()? as usize;
    if compression_len == 0 {
        return Err(ClientHelloError::Malformed("empty compression vector"));
    }
    cursor.take(compression_len)?;

    let extensions_len = cursor.u16()? as usize;
    let mut extensions_cursor = Cursor::new(cursor.take(extensions_len)?);
    if !cursor.is_empty() {
        return Err(ClientHelloError::Malformed("trailing ClientHello bytes"));
    }

    let mut server_name = None;
    let mut alpn = Vec::new();
    let mut extensions = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut supported_versions = Vec::new();
    let mut has_encrypted_client_hello = false;

    while !extensions_cursor.is_empty() {
        let extension_type = extensions_cursor.u16()?;
        let extension_len = extensions_cursor.u16()? as usize;
        let data = extensions_cursor.take(extension_len)?;
        if is_grease(extension_type) {
            continue;
        }
        extensions.push(extension_type);

        match extension_type {
            0x0000 => {
                if server_name.is_some() {
                    return Err(ClientHelloError::Malformed("duplicate SNI extension"));
                }
                server_name = Some(parse_sni(data)?);
            }
            0x0010 => alpn = parse_alpn(data)?,
            0x000d => signature_algorithms = parse_u16_vector_u16_length(data)?,
            0x002b => supported_versions = parse_supported_versions(data)?,
            // encrypted_client_hello (draft and final code points are both treated
            // conservatively; routing must not rely on an observable public name).
            0xfe0d | 0xfe0e => has_encrypted_client_hello = true,
            _ => {}
        }
    }

    let ja4 = build_ja4(
        legacy_version,
        server_name.is_some(),
        &ciphers,
        &extensions,
        &alpn,
        &signature_algorithms,
        &supported_versions,
    );

    Ok(ClientHello {
        server_name,
        alpn,
        ja4,
        has_encrypted_client_hello,
        legacy_version,
        cipher_suites: ciphers,
        extensions,
    })
}

fn parse_sni(data: &[u8]) -> Result<String, ClientHelloError> {
    let mut cursor = Cursor::new(data);
    let list_len = cursor.u16()? as usize;
    let mut list = Cursor::new(cursor.take(list_len)?);
    if !cursor.is_empty() {
        return Err(ClientHelloError::Malformed("trailing SNI bytes"));
    }
    let mut result = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name_len = list.u16()? as usize;
        let name = list.take(name_len)?;
        if name_type == 0 {
            if result.is_some() {
                return Err(ClientHelloError::Malformed("multiple DNS SNI entries"));
            }
            let name =
                std::str::from_utf8(name).map_err(|_| ClientHelloError::InvalidServerName)?;
            if !valid_dns_name(name) {
                return Err(ClientHelloError::InvalidServerName);
            }
            result = Some(name.to_ascii_lowercase());
        }
    }
    result.ok_or(ClientHelloError::InvalidServerName)
}

fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.is_ascii()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_alpn(data: &[u8]) -> Result<Vec<Vec<u8>>, ClientHelloError> {
    let mut cursor = Cursor::new(data);
    let list_len = cursor.u16()? as usize;
    let mut list = Cursor::new(cursor.take(list_len)?);
    if !cursor.is_empty() {
        return Err(ClientHelloError::Malformed("trailing ALPN bytes"));
    }
    let mut protocols = Vec::new();
    while !list.is_empty() {
        let len = list.u8()? as usize;
        if len == 0 {
            return Err(ClientHelloError::Malformed("empty ALPN protocol"));
        }
        let protocol = list.take(len)?;
        protocols.push(protocol.to_vec());
    }
    Ok(protocols)
}

fn parse_u16_vector_u16_length(data: &[u8]) -> Result<Vec<u16>, ClientHelloError> {
    let mut cursor = Cursor::new(data);
    let len = cursor.u16()? as usize;
    if len == 0 || !len.is_multiple_of(2) {
        return Err(ClientHelloError::Malformed("invalid u16 vector"));
    }
    let mut values = Cursor::new(cursor.take(len)?);
    if !cursor.is_empty() {
        return Err(ClientHelloError::Malformed("trailing u16 vector bytes"));
    }
    let mut result = Vec::new();
    while !values.is_empty() {
        let value = values.u16()?;
        if !is_grease(value) {
            result.push(value);
        }
    }
    Ok(result)
}

fn parse_supported_versions(data: &[u8]) -> Result<Vec<u16>, ClientHelloError> {
    let mut cursor = Cursor::new(data);
    let len = cursor.u8()? as usize;
    if len == 0 || !len.is_multiple_of(2) {
        return Err(ClientHelloError::Malformed("invalid supported_versions"));
    }
    let mut values = Cursor::new(cursor.take(len)?);
    if !cursor.is_empty() {
        return Err(ClientHelloError::Malformed(
            "trailing supported_versions bytes",
        ));
    }
    let mut result = Vec::new();
    while !values.is_empty() {
        let value = values.u16()?;
        if !is_grease(value) {
            result.push(value);
        }
    }
    Ok(result)
}

fn is_grease(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) as u8 == value as u8
}

fn build_ja4(
    legacy_version: u16,
    has_sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    alpn: &[Vec<u8>],
    signatures: &[u16],
    supported_versions: &[u16],
) -> String {
    let version = supported_versions
        .iter()
        .copied()
        .max()
        .unwrap_or(legacy_version);
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    };
    let alpn_marker = alpn
        .first()
        .map_or_else(|| "00".to_owned(), |p| alpn_marker(p));
    let a = format!(
        "t{version}{}{:02}{:02}{alpn_marker}",
        if has_sni { "d" } else { "i" },
        ciphers.len().min(99),
        extensions.len().min(99),
    );

    let mut sorted_ciphers = ciphers.to_vec();
    sorted_ciphers.sort_unstable();
    let b = hash_or_zero(&join_hex(&sorted_ciphers));

    let mut filtered_extensions: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|value| *value != 0x0000 && *value != 0x0010)
        .collect();
    filtered_extensions.sort_unstable();
    let c = if filtered_extensions.is_empty() {
        "000000000000".to_owned()
    } else {
        let mut input = join_hex(&filtered_extensions);
        if !signatures.is_empty() {
            input.push('_');
            input.push_str(&join_hex(signatures));
        }
        hash_or_zero(&input)
    };
    format!("{a}_{b}_{c}")
}

fn alpn_marker(protocol: &[u8]) -> String {
    let bytes = protocol;
    if bytes.is_empty() {
        return "00".to_owned();
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        let encoded = hex(bytes);
        format!(
            "{}{}",
            encoded.as_bytes()[0] as char,
            encoded.as_bytes()[encoded.len() - 1] as char
        )
    }
}

fn join_hex(values: &[u16]) -> String {
    let mut result = String::with_capacity(values.len() * 5);
    for (index, value) in values.iter().enumerate() {
        if index != 0 {
            result.push(',');
        }
        write!(&mut result, "{value:04x}").unwrap();
    }
    result
}

fn hash_or_zero(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_owned();
    }
    let digest = Sha256::digest(input.as_bytes());
    hex(&digest)[..12].to_owned()
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client_hello() -> Vec<u8> {
        // Values from the public JA4 specification's worked example.
        let ciphers: [u16; 15] = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let extensions: [u16; 16] = [
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
            0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let signatures: [u16; 8] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]);
        body.push(0); // session ID
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for value in ciphers {
            body.extend_from_slice(&value.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]); // null compression

        let mut extension_bytes = Vec::new();
        for extension in extensions {
            extension_bytes.extend_from_slice(&extension.to_be_bytes());
            let data = match extension {
                0x0000 => {
                    let name = b"example.com";
                    let mut value = Vec::new();
                    value.extend_from_slice(&(name.len() as u16 + 3).to_be_bytes());
                    value.push(0);
                    value.extend_from_slice(&(name.len() as u16).to_be_bytes());
                    value.extend_from_slice(name);
                    value
                }
                0x0010 => vec![0, 3, 2, b'h', b'2'],
                0x000d => {
                    let mut value = Vec::new();
                    value.extend_from_slice(&((signatures.len() * 2) as u16).to_be_bytes());
                    for signature in signatures {
                        value.extend_from_slice(&signature.to_be_bytes());
                    }
                    value
                }
                0x002b => vec![2, 0x03, 0x04],
                _ => Vec::new(),
            };
            extension_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extension_bytes.extend_from_slice(&data);
        }
        body.extend_from_slice(&(extension_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension_bytes);

        let mut handshake = vec![1];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![22, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_fragmented_hello_and_matches_ja4_spec_example() {
        let bytes = sample_client_hello();
        let mut decoder = ClientHelloDecoder::default();
        let mut hello = None;
        for byte in &bytes {
            if let Some(parsed) = decoder.push(&[*byte]).unwrap() {
                hello = Some(parsed);
                break;
            }
        }
        let hello = hello.expect("complete ClientHello");
        assert_eq!(hello.server_name.as_deref(), Some("example.com"));
        assert_eq!(hello.alpn, [b"h2".to_vec()]);
        assert_eq!(hello.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(decoder.buffered_bytes(), bytes.as_slice());
    }

    #[test]
    fn enforces_buffer_bound() {
        let mut decoder = ClientHelloDecoder::new(8);
        assert_eq!(decoder.push(&[0; 9]), Err(ClientHelloError::TooLarge));
    }

    #[test]
    fn rejects_non_tls_input() {
        let mut decoder = ClientHelloDecoder::default();
        assert_eq!(
            decoder.push(b"GET / HTTP/1.1\r\n"),
            Err(ClientHelloError::NotHandshake)
        );
    }

    #[test]
    fn grease_is_ignored() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x4469));
    }

    #[test]
    fn alpn_marker_follows_non_ascii_rule() {
        assert_eq!(alpn_marker(b"h2"), "h2");
        assert_eq!(alpn_marker(b"http/1.1"), "h1");
        assert_eq!(alpn_marker(b" a"), "21");
    }
}
