mod connect;

use anyhow::{Context, Result};
use clap::Parser;
use connect::Proxy;
use goodboring_core::policy::{
    BypassRule, DEFAULT_BYPASS_CACHE_CAPACITY, FlowPolicy, PolicyConfig, ProtectionMode,
    UnknownFlowAction,
};
use goodboring_core::upstream::{TrustOptions, strict_client_config};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "goodboring-proxy",
    about = "Fail-closed development CONNECT proxy for BoringSuccessVPN",
    long_about = None
)]
struct Arguments {
    #[arg(long, value_enum, default_value_t = ModeArgument::Balanced)]
    mode: ModeArgument,

    /// Classify and pass traffic without attempting mitigation.
    #[arg(long)]
    observe_only: bool,

    /// Loopback is the safe default. Do not expose this proxy to a network.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// Additional PEM-encoded CA certificate, intended for local testing.
    #[arg(long)]
    root_ca: Option<PathBuf>,

    /// Exact host:port to pass through for mTLS/channel binding. Unprotected.
    #[arg(long = "bypass", value_name = "HOST:PORT", action = clap::ArgAction::Append)]
    bypass: Vec<String>,

    /// Compatibility mode: pass malformed/unknown TLS through; non-TLS always passes.
    #[arg(long)]
    allow_unknown_passthrough: bool,

    /// After validated upstream + rejected local handshake, bypass later retries
    /// with the same SNI and JA4. This weakens protection.
    #[arg(long)]
    allow_client_rejection_bypass: bool,

    /// Maximum simultaneous CONNECT sessions.
    #[arg(long, default_value_t = 64)]
    max_connections: usize,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ModeArgument {
    Strict,
    Balanced,
    Compatibility,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    let arguments = Arguments::parse();
    if !arguments.listen.ip().is_loopback() {
        anyhow::bail!("refusing to listen on a non-loopback address in the development proxy");
    }
    if arguments.max_connections == 0 || arguments.max_connections > 1024 {
        anyhow::bail!("--max-connections must be between 1 and 1024");
    }

    let additional_roots = match arguments.root_ca {
        Some(path) => load_pem_certificates(&path)
            .with_context(|| format!("failed to load root CA {}", path.display()))?,
        None => Vec::new(),
    };
    let upstream = strict_client_config(TrustOptions {
        additional_roots,
        crls: Vec::new(),
    })?;
    let manual_bypass = arguments
        .bypass
        .iter()
        .map(|value| {
            let destination = connect::parse_authority(value)
                .with_context(|| format!("invalid --bypass value {value:?}"))?;
            Ok(BypassRule {
                host: destination.host,
                port: destination.port,
                reason: "manual mTLS/channel-binding bypass (unprotected)".to_owned(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if !manual_bypass.is_empty() {
        warn!(
            count = manual_bypass.len(),
            "manual passthrough rules are unprotected"
        );
    }

    let mode = match arguments.mode {
        ModeArgument::Strict => ProtectionMode::Strict,
        ModeArgument::Balanced => ProtectionMode::Balanced,
        ModeArgument::Compatibility => ProtectionMode::Compatibility,
    };
    let policy = FlowPolicy::new(PolicyConfig {
        mode,
        observe_only: arguments.observe_only,
        unknown_tcp: if arguments.allow_unknown_passthrough {
            UnknownFlowAction::PassThrough
        } else {
            UnknownFlowAction::Drop
        },
        allow_client_rejection_bypass: arguments.allow_client_rejection_bypass,
        manual_bypass,
        bypass_cache_capacity: NonZeroUsize::new(DEFAULT_BYPASS_CACHE_CAPACITY).unwrap(),
        ..PolicyConfig::default()
    });
    let proxy = Arc::new(Proxy::new(upstream, policy, arguments.max_connections));
    let listener = TcpListener::bind(arguments.listen)
        .await
        .with_context(|| format!("failed to bind {}", arguments.listen))?;
    info!(listen = %arguments.listen, ?mode, observe_only = arguments.observe_only, "BoringSuccessVPN development proxy ready");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("accept failed")?;
                let proxy = proxy.clone();
                tokio::spawn(async move {
                    if let Err(error) = proxy.handle(stream).await {
                        info!(%peer, error = %format!("{error:#}"), "connection closed");
                    }
                });
            }
            signal = tokio::signal::ctrl_c() => {
                signal.context("failed to listen for Ctrl-C")?;
                info!("shutting down");
                return Ok(());
            }
        }
    }
}

fn load_pem_certificates(
    path: &PathBuf,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use base64::Engine as _;
    let pem = std::fs::read_to_string(path)?;
    let mut result = Vec::new();
    let mut remaining = pem.as_str();
    while let Some(start) = remaining.find("-----BEGIN CERTIFICATE-----") {
        remaining = &remaining[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = remaining
            .find("-----END CERTIFICATE-----")
            .context("unterminated certificate PEM block")?;
        let encoded: String = remaining[..end]
            .chars()
            .filter(|character| !character.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD.decode(encoded)?;
        result.push(rustls::pki_types::CertificateDer::from(der));
        remaining = &remaining[end + "-----END CERTIFICATE-----".len()..];
    }
    if result.is_empty() {
        anyhow::bail!("no certificate PEM blocks found");
    }
    Ok(result)
}
