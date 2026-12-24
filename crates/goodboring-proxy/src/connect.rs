use anyhow::{Context, Result, bail};
use goodboring_core::boringfail::BoringfailIdentity;
use goodboring_core::policy::{Action, Destination, FlowPolicy, UpstreamValidation};
use goodboring_core::tls12::{Tls12Inspection, Tls12Inspector};
use goodboring_core::upstream::server_name;
use goodboring_core::{ClientHello, ClientHelloDecoder};
use rustls::ClientConfig;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Proxy {
    identity: BoringfailIdentity,
    upstream_config: Arc<ClientConfig>,
    policy: Mutex<FlowPolicy>,
    connections: Arc<Semaphore>,
}

impl Proxy {
    pub fn new(
        upstream_config: Arc<ClientConfig>,
        policy: FlowPolicy,
        max_connections: usize,
    ) -> Self {
        Self {
            identity: BoringfailIdentity::generate().expect("generate interception identity"),
            upstream_config,
            policy: Mutex::new(policy),
            connections: Arc::new(Semaphore::new(max_connections)),
        }
    }

    pub async fn handle(&self, client: TcpStream) -> Result<()> {
        let permit = self.connections.clone().try_acquire_owned();
        let Ok(_permit) = permit else {
            warn!("connection limit reached");
            return Ok(());
        };
        self.handle_inner(client).await
    }

    async fn handle_inner(&self, mut client: TcpStream) -> Result<()> {
        client.set_nodelay(true).ok();
        let initial = timeout(Duration::from_secs(10), read_connect_request(&mut client))
            .await
            .context("CONNECT request timeout")??;
        let (destination, leftover) = match initial {
            Ok(value) => value,
            Err(response) => {
                client.write_all(response.as_bytes()).await.ok();
                client.shutdown().await.ok();
                bail!("rejected non-CONNECT request");
            }
        };
        info!(host = %destination.host, port = destination.port, "CONNECT accepted");
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let mut client = PrefixedStream::new(client, leftover);

        let (hello, encoded_hello) = match read_client_hello(&mut client).await {
            Ok(value) => value,
            Err((error, buffered, non_tls)) => {
                let action = if non_tls {
                    self.policy.lock().await.evaluate_non_tls()
                } else {
                    self.policy.lock().await.evaluate_unknown_tcp()
                };
                return self
                    .handle_unrecognized(client, destination, buffered, action, format!("{error}"))
                    .await;
            }
        };

        let action = self.policy.lock().await.evaluate_tcp(&destination, &hello);
        match action {
            Action::PassThrough(reason) => {
                self.passthrough(client, destination, encoded_hello, reason)
                    .await
            }
            Action::Drop(reason) => bail!("policy dropped connection: {reason:?}"),
            Action::Intercept => {
                validate_sni(&destination, &hello)?;
                if hello.has_encrypted_client_hello {
                    let action = self.policy.lock().await.evaluate_unsupported_tls();
                    return match action {
                        Action::PassThrough(reason) => {
                            self.passthrough(client, destination, encoded_hello, reason)
                                .await
                        }
                        _ => bail!("ECH is unsupported and blocked by Strict mode"),
                    };
                }
                self.intercept(client, destination, hello, encoded_hello)
                    .await
            }
        }
    }

    async fn passthrough(
        &self,
        mut client: PrefixedStream<TcpStream>,
        destination: Destination,
        encoded_hello: Vec<u8>,
        reason: goodboring_core::PassThroughReason,
    ) -> Result<()> {
        info!(host = %destination.host, ?reason, "explicit passthrough");
        let inspect = matches!(
            reason,
            goodboring_core::PassThroughReason::Manual(_)
                | goodboring_core::PassThroughReason::LearnedRejectedUnprotected
                | goodboring_core::PassThroughReason::UnsupportedUnprotected
        );
        let mut upstream = connect_tcp(&destination).await?;
        upstream.write_all(&encoded_hello).await?;
        if inspect {
            inspect_tls12_upstream(&mut upstream, &mut client).await?;
        }
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(())
    }

    async fn handle_unrecognized(
        &self,
        mut client: PrefixedStream<TcpStream>,
        destination: Destination,
        buffered: Vec<u8>,
        action: Action,
        parse_error: String,
    ) -> Result<()> {
        match action {
            Action::PassThrough(reason) => {
                warn!(host = %destination.host, ?reason, error = parse_error, "non-intercepted traffic is passed through");
                let mut upstream = connect_tcp(&destination).await?;
                upstream.write_all(&buffered).await?;
                tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                Ok(())
            }
            _ => bail!("unrecognized traffic blocked: {parse_error}"),
        }
    }

    async fn intercept(
        &self,
        client: PrefixedStream<TcpStream>,
        destination: Destination,
        hello: ClientHello,
        encoded_hello: Vec<u8>,
    ) -> Result<()> {
        let mut upstream_config = (*self.upstream_config).clone();
        upstream_config.alpn_protocols = hello.alpn.clone();
        let upstream_socket = connect_tcp(&destination).await?;
        let name = server_name(&destination.host)?;
        let connector = TlsConnector::from(Arc::new(upstream_config));
        let upstream = match timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connector.connect(name, upstream_socket),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                self.policy
                    .lock()
                    .await
                    .note_upstream_validation_failed(&destination, &hello);
                bail!("upstream TLS validation failed (never passthrough): {error}");
            }
            Err(_) => {
                self.policy
                    .lock()
                    .await
                    .note_upstream_validation_failed(&destination, &hello);
                bail!("upstream TLS handshake timeout (never passthrough)");
            }
        };
        let origin_chain = upstream
            .get_ref()
            .1
            .peer_certificates()
            .unwrap_or_default()
            .to_vec();
        if origin_chain.is_empty() {
            bail!("validated upstream supplied no certificates");
        }
        info!(host = %destination.host, ja4 = %hello.ja4, certificates = origin_chain.len(), "upstream TLS validated");

        let server_config = self
            .identity
            .server_config(origin_chain, hello.alpn.clone())?;
        let acceptor = TlsAcceptor::from(server_config);
        let replay = PrefixedStream::new(client, encoded_hello);
        let mut downstream =
            match timeout(DOWNSTREAM_HANDSHAKE_TIMEOUT, acceptor.accept(replay)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    if is_certificate_rejection(&error) {
                        self.policy.lock().await.note_client_rejected(
                            &destination,
                            &hello,
                            UpstreamValidation::Succeeded,
                        );
                    }
                    bail!("local client rejected malformed-leaf handshake: {error}");
                }
                Err(_) => bail!("local TLS handshake timeout; no bypass created"),
            };
        self.policy
            .lock()
            .await
            .note_mitm_succeeded(&destination, &hello);
        let mut upstream = upstream;
        let copied = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await?;
        debug!(host = %destination.host, bytes = copied.0 + copied.1, "protected relay complete");
        Ok(())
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

async fn inspect_tls12_upstream<S>(upstream: &mut TcpStream, client: &mut S) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut inspector = Tls12Inspector::default();
    timeout(UPSTREAM_CONNECT_TIMEOUT, async {
        let mut buffer = [0u8; 4096];
        loop {
            let count = upstream.read(&mut buffer).await?;
            if count == 0 {
                bail!("EOF before passive TLS inspection completed");
            }
            match inspector.push(&buffer[..count])? {
                Tls12Inspection::Pending => {}
                Tls12Inspection::Valid | Tls12Inspection::UnsupportedVersion => {
                    client.write_all(inspector.buffered_bytes()).await?;
                    return Ok(());
                }
            }
        }
    })
    .await
    .context("passive TLS inspection timeout")?
}

async fn connect_tcp(destination: &Destination) -> Result<TcpStream> {
    timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((destination.host.as_str(), destination.port)),
    )
    .await
    .context("upstream TCP timeout")?
    .context("upstream TCP connection failed")
}

fn validate_sni(destination: &Destination, hello: &ClientHello) -> Result<()> {
    if destination.host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    match hello.server_name.as_deref() {
        Some(name) if name.eq_ignore_ascii_case(&destination.host) => Ok(()),
        Some(name) => bail!("SNI/CONNECT mismatch: {name} != {}", destination.host),
        None => bail!("DNS CONNECT without SNI is blocked in strict mode"),
    }
}

async fn read_client_hello<S>(
    stream: &mut S,
) -> std::result::Result<(ClientHello, Vec<u8>), (anyhow::Error, Vec<u8>, bool)>
where
    S: AsyncRead + Unpin,
{
    let mut decoder = ClientHelloDecoder::default();
    let result = timeout(CLIENT_HELLO_TIMEOUT, async {
        let mut buffer = [0u8; 4096];
        loop {
            let count = stream
                .read(&mut buffer)
                .await
                .map_err(|error| (anyhow::Error::new(error), false))?;
            if count == 0 {
                return Err((anyhow::anyhow!("EOF before complete ClientHello"), false));
            }
            match decoder.push(&buffer[..count]) {
                Ok(Some(hello)) => {
                    return Ok((hello, decoder.buffered_bytes().to_vec()));
                }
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

type ConnectRequest = Result<(Destination, Vec<u8>), String>;

async fn read_connect_request(stream: &mut TcpStream) -> Result<ConnectRequest> {
    let mut bytes = Vec::with_capacity(2048);
    let mut buffer = [0u8; 1024];
    let header_end = loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            bail!("EOF before CONNECT headers");
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > MAX_HTTP_HEADER_BYTES {
            bail!("CONNECT headers too large");
        }
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(&bytes[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Ok(Err("HTTP/1.1 400 Bad Request\r\n\r\n".to_owned())),
    }
    if request.method != Some("CONNECT") {
        return Ok(Err(
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n\r\n".to_owned(),
        ));
    }
    let Some(authority) = request.path else {
        return Ok(Err("HTTP/1.1 400 Bad Request\r\n\r\n".to_owned()));
    };
    match parse_authority(authority) {
        Ok(destination) => Ok(Ok((destination, bytes[header_end..].to_vec()))),
        Err(_) => Ok(Err("HTTP/1.1 400 Bad Request\r\n\r\n".to_owned())),
    }
}

pub fn parse_authority(authority: &str) -> Result<Destination> {
    if authority.is_empty() || authority.contains('@') || authority.contains('/') {
        bail!("invalid authority");
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let closing = rest.find(']').context("unterminated IPv6 literal")?;
        let host = &rest[..closing];
        let suffix = &rest[closing + 1..];
        let port = suffix.strip_prefix(':').context("missing port")?;
        (host, port)
    } else {
        authority.rsplit_once(':').context("missing port")?
    };
    if host.contains(':') && !authority.starts_with('[') {
        bail!("IPv6 literals must be bracketed");
    }
    let port = port.parse::<u16>()?;
    Ok(Destination::new(host, port)?)
}

/// Replays bytes consumed during protocol sniffing into Rustls. No handshake
/// bytes are discarded, and a rejected handshake is never replayed to origin.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_certificate_alerts_qualify_for_retry_bypass() {
        fn tls_io_error(error: rustls::Error) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, error)
        }

        assert!(is_certificate_rejection(&tls_io_error(
            rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate)
        )));
        assert!(is_certificate_rejection(&tls_io_error(
            rustls::Error::AlertReceived(rustls::AlertDescription::DecodeError)
        )));
        assert!(!is_certificate_rejection(&tls_io_error(
            rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion)
        )));
        assert!(!is_certificate_rejection(&tls_io_error(
            rustls::Error::General("internal failure".to_owned())
        )));
    }

    #[test]
    fn parses_connect_authorities() {
        assert_eq!(
            parse_authority("example.com:443").unwrap(),
            Destination::new("example.com", 443).unwrap()
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443").unwrap(),
            Destination::new("2001:db8::1", 8443).unwrap()
        );
        assert!(parse_authority("example.com").is_err());
        assert!(parse_authority("2001:db8::1:443").is_err());
        assert!(parse_authority("user@example.com:443").is_err());
    }

    use goodboring_core::policy::{BypassRule, PolicyConfig};
    use goodboring_core::upstream::{TrustOptions, strict_client_config};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    struct TestPki {
        server_config: Arc<ServerConfig>,
        tls12_server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
    }

    fn test_pki() -> TestPki {
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = KeyPair::generate().unwrap();
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_certificate = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_key_der =
            || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_certificate.der().clone()], leaf_key_der())
            .unwrap();
        let tls12_server_config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_certificate.der().clone()], leaf_key_der())
                .unwrap();
        let client_config = strict_client_config(TrustOptions {
            additional_roots: vec![ca_certificate.der().clone()],
            crls: Vec::new(),
        })
        .unwrap();
        TestPki {
            server_config: Arc::new(server_config),
            tls12_server_config: Arc::new(tls12_server_config),
            client_config,
        }
    }

    async fn origin_server(listener: TcpListener, config: Arc<ServerConfig>, respond: bool) {
        let (socket, _) = listener.accept().await.unwrap();
        let Ok(mut tls) = TlsAcceptor::from(config).accept(socket).await else {
            return;
        };
        if respond {
            let mut ping = [0; 4];
            tls.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        } else {
            let mut byte = [0];
            let _ = tls.read(&mut byte).await;
        }
    }

    async fn connect_via_proxy(proxy: SocketAddr, origin_port: u16) -> TcpStream {
        let mut socket = TcpStream::connect(proxy).await.unwrap();
        socket
            .write_all(format!("CONNECT localhost:{origin_port} HTTP/1.1\r\nHost: localhost:{origin_port}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        socket
    }

    async fn start_proxy(proxy: Arc<Proxy>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = proxy.handle(socket).await;
        });
        address
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets, denied by the build sandbox"]
    async fn validated_origin_still_rejects_non_vulnerable_client() {
        let pki = test_pki();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(origin_server(origin, pki.server_config.clone(), false));
        let proxy = Arc::new(Proxy::new(
            pki.client_config.clone(),
            FlowPolicy::new(PolicyConfig::default()),
            4,
        ));
        let proxy_address = start_proxy(proxy).await;
        let socket = connect_via_proxy(proxy_address, origin_port).await;
        let result = TlsConnector::from(pki.client_config)
            .connect(server_name("localhost").unwrap(), socket)
            .await;
        assert!(
            result.is_err(),
            "normal Rustls must reject the malformed leaf"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets, denied by the build sandbox"]
    async fn manual_bypass_relays_original_tls_without_modification() {
        let pki = test_pki();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(origin_server(origin, pki.server_config.clone(), true));
        let policy = FlowPolicy::new(PolicyConfig {
            manual_bypass: vec![BypassRule {
                host: "localhost".to_owned(),
                port: origin_port,
                reason: "test mTLS".to_owned(),
            }],
            ..PolicyConfig::default()
        });
        let proxy = Arc::new(Proxy::new(pki.client_config.clone(), policy, 4));
        let proxy_address = start_proxy(proxy).await;
        let socket = connect_via_proxy(proxy_address, origin_port).await;
        let mut tls = TlsConnector::from(pki.client_config)
            .connect(server_name("localhost").unwrap(), socket)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut pong = [0; 4];
        tls.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn manual_bypass_tls12_passive_inspection_relays_valid_chain() {
        let pki = test_pki();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(origin_server(origin, pki.tls12_server_config.clone(), true));
        let policy = FlowPolicy::new(PolicyConfig {
            manual_bypass: vec![BypassRule {
                host: "localhost".to_owned(),
                port: origin_port,
                reason: "test TLS 1.2 mTLS".to_owned(),
            }],
            ..PolicyConfig::default()
        });
        let proxy = Arc::new(Proxy::new(pki.client_config.clone(), policy, 4));
        let proxy_address = start_proxy(proxy).await;
        let socket = connect_via_proxy(proxy_address, origin_port).await;
        let mut tls = TlsConnector::from(pki.client_config)
            .connect(server_name("localhost").unwrap(), socket)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut pong = [0; 4];
        tls.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets, denied by the build sandbox"]
    async fn invalid_upstream_cannot_create_retry_bypass() {
        let pki = test_pki();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(origin_server(origin, pki.server_config.clone(), false));
        let proxy = Arc::new(Proxy::new(
            strict_client_config(TrustOptions::default()).unwrap(),
            FlowPolicy::new(PolicyConfig {
                allow_client_rejection_bypass: true,
                ..PolicyConfig::default()
            }),
            4,
        ));
        let proxy_address = start_proxy(proxy.clone()).await;
        let socket = connect_via_proxy(proxy_address, origin_port).await;
        let result = TlsConnector::from(pki.client_config.clone())
            .connect(server_name("localhost").unwrap(), socket)
            .await;
        assert!(result.is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(proxy.policy.lock().await.cached_bypass_count(), 0);
    }
}
