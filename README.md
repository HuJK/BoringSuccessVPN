# BoringSuccessVPN

BoringSuccessVPN is an experimental, fail-closed **compensating control** for
CVE-2026-114015 on Apple devices that cannot immediately install a fixed release.
It does not patch iOS and must not be represented as complete protection.

> **Current status: experimental on-device prototype, not production-ready.**
> The Rust engine is linked into PacketTunnel and defaults to Balanced mode. Host and
> packet-level tests pass. A Release build starts on an iPhone 16 Pro running
> iOS 27.3.1, preserves RoamRun, and keeps the tunnel up. A vPhone 3.4.1 VM running
> unpatched iOS 27.0.1 accepted the malformed-leaf chain in Safari and loaded
> apple.com and cloudflare.com through the tunnel. A vPhone 3.4.5 VM running patched
> iOS 27.3.1 (`24C101`) rejected the local malformed-leaf handshake
> (`tcp_local_rejections > 0`, `tcp_intercepts = 0`); Balanced learned the rejection
> and passed later retries, while Strict kept blocking. Long-running memory behavior,
> physical unpatched-device coverage, and comprehensive leak testing still require
> validation.

## Implemented

- Incremental, allocation-bounded TLS ClientHello decoding, including fragmented
  TLS records, SNI, ALPN, ECH detection, and JA4.
- SNI + JA4 scoped learning; records expire after 7 days and clear on OS changes.
- Strict, Balanced, Compatibility, plus a separate observe-only switch.
- Non-TLS and measured third-party TLS pass; unknown/Apple QUIC drops outside Compatibility.
- Upstream Rustls/WebPKI certificate-chain, hostname, and validity verification.
- Self-interception with the malformed-leaf chain for both TLS 1.2 and TLS 1.3,
  after strict upstream Rustls/WebPKI validation. A client that rejects the local
  handshake is blocked in Strict mode and learns an unprotected SNI + JA4 bypass in
  Balanced/Compatibility mode; upstream validation failure never becomes passthrough.
- Passive TLS 1.2 passthrough inspection on learned/manual passthrough paths:
  ServerHello/Certificate bytes are held until the chain parses; malformed leaves
  are blocked before reaching the app. TLS 1.3 cannot be inspected after encryption
  and stays marked unprotected on those explicit passthrough paths.
- Optional CRL input in the core API. The current CLI does not yet fetch/update
  CRLs or OCSP and therefore does not claim SecTrust revocation/CT parity.
- Per-process ECDSA interception identity with no persistent trusted CA.
- Malformed-leaf chain construction compatible with the approach described in
  mitmproxy PR #8731. Origin certificates are accepted only from an authenticated
  upstream session.
- No fallback when upstream TCP/TLS validation fails.
- Learning only after validated upstream and a certificate-related client alert;
  EOF, protocol errors, and timeouts do not qualify. Successful MITM keys never
  automatically downgrade to passthrough.
- Loopback-only development CONNECT proxy with connection and handshake limits.
- `NEPacketTunnelFlow` ↔ C FFI ↔ bounded smoltcp engine, with a tested SYN →
  SYN-ACK packet path and TCP connection limits.
- Bounded IPv4/IPv6 fragment reassembly before protocol decisions, including
  IPv6 extension-header traversal and overlap/expiry limits.
- Per-datagram QUIC Initial / DTLS ClientHello candidate checks. Other UDP uses
  bounded NAT sessions; suspected handshakes block outside Compatibility mode.
- Allocation-free tunnel counters exposed through the C ABI and written to
  `packet-tunnel.log` for on-device validation.
- XcodeGen iOS app and PacketTunnel extension with explicit IPv4/IPv6 default
  routes, start/stop controls, and mode/observation settings. Local networks,
  multicast, and Xcode device communication bypass the tunnel through excluded
  routes so LAN port forwarding and debugging remain reachable; these paths are
  unprotected. `NEVPNProtocol.includeAllNetworks` and `enforceRoutes` are
  deliberately disabled because they caused NECP packet drops on patched iOS
  27.3.1; system-scoped flows outside the default route are therefore best-effort
  coverage, not a guaranteed bypass list. Balanced passes DTLS media traffic but
  blocks unknown/Apple QUIC to encourage TCP fallback.

## Explicitly not implemented

- QUIC Initial decryption, QUIC transport-parameter fingerprints, DTLS
  fingerprints/passive certificate checks, and IP-fragment reassembly tests.
- Persistent/user-editable fingerprint and learning stores, plus per-flow UI
  diagnostics. The measured fingerprint database currently starts empty.
- Passive TLS 1.2 trust/hostname/revocation validation: the inspector currently
  enforces certificate structure, not full SecTrust/WebPKI policy.
- mTLS or channel-binding interception. Exact host/port manual bypass is needed
  and remains unprotected.
- STARTTLS protocol parsers, transparent proxying, or production root/CRL updates.
- Physical vulnerable-device coverage, pinning compatibility tests, long-run
  memory/jetsam measurements, comprehensive leak tests, and App Store eligibility.
  VM tests cover only the tested Safari flows and VMs, not proof of mitigation.
- System-service coverage through `includeAllNetworks`/`enforceRoutes`; both are
  disabled after the NECP drops observed on patched iOS 27.3.1.

Apple's [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)
says packets read from `NEPacketTunnelFlow` are intended to be sent to a remote
tunnel server, not reinjected into a local proxy. This makes the proposed
on-device design an unsupported-use research prototype. A trusted remote gateway
is the lower-risk implementation path.

## Build and test

Requirements: Rust 1.92 or newer. Xcode 27, XcodeGen, and rustup with the
`aarch64-apple-ios` / `aarch64-apple-ios-sim` targets are needed for iOS.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
./scripts/verify.sh
```

The default suite has no network dependency. Three end-to-end proxy tests need
loopback TCP sockets and are ignored in restricted sandboxes:

```sh
RUN_LOOPBACK_TESTS=1 ./scripts/verify.sh
```

### Development CONNECT proxy

```sh
cargo run -p goodboring-proxy -- --listen 127.0.0.1:8080
```

The proxy accepts only loopback connections. Non-vulnerable clients are expected
to reject its malformed leaf; use an owned, unpatched Apple test device for the
actual acceptance test. Do not expose this development proxy to a network.

Optional compatibility switches are deliberately explicit:

```sh
# Unprotected: passes unrecognized TCP through.
cargo run -p goodboring-proxy -- --allow-unknown-passthrough

# Explicitly allow unprotected learning for later retries with the same SNI and
# JA4, after validated upstream and a certificate-related local rejection.
cargo run -p goodboring-proxy -- --allow-client-rejection-bypass

# Unprotected exact destination for mTLS/channel binding.
cargo run -p goodboring-proxy -- --bypass mdm.example.com:443
```

For a private local test CA:

```sh
cargo run -p goodboring-proxy -- --root-ca /absolute/path/test-ca.pem
```

### iOS app and packet engine

```sh
./scripts/build-ios-core.sh
./scripts/generate-ios.sh
open ios/BoringSuccessVPN.xcodeproj
```

Select a development team and provisioning profiles with the Network Extension
entitlement. The bundle IDs are `org.hujk.goodboringvpn` and
`org.hujk.goodboringvpn.PacketTunnel`. Enable **Network Extensions → Packet
Tunnel** for both App IDs; Personal VPN is not required. See
[docs/IOS_SIGNING.zh-TW.md](docs/IOS_SIGNING.zh-TW.md) for Portal instructions.
The extension starts the Rust engine with the selected mode (Balanced by default). A successful build or a
connected VPN indicator does not establish device-wide protection.

## Security model

Only flows that complete both (1) strict upstream validation and (2) local
self-interception move onto the protected relay path. Recognized non-TLS and
approved third-party flows pass outside the mitigation; unknown TLS and suspected
QUIC/DTLS handshakes drop in Strict mode. Any configured passthrough is outside
the mitigation.

JA4 is not an application identity. SNI + JA4 reduces accidental sharing between
TLS stacks but cannot distinguish two apps with the same fingerprint. The exact
fingerprint database starts empty until rules are measured on real devices.

See [the three-mode policy matrix](docs/POLICY_MODES.zh-TW.md). Observation mode
(`--observe-only`) passes all traffic, including QUIC, DTLS, and unknown TCP,
without mitigation; it is intended for initial fingerprint collection. On non-MDM
packet tunnels there is no originating bundle ID/PID available to this core.

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/POLICY_MODES.zh-TW.md](docs/POLICY_MODES.zh-TW.md),
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and
[docs/TESTING.md](docs/TESTING.md) before using the code.

## References

- [Apple security advisory for iOS/iPadOS 27.3.1](https://support.apple.com/en-us/150281)
- [mitmproxy PR #8731](https://github.com/mitmproxy/mitmproxy/pull/8731)
- [Public root-cause analysis by SPR](https://www.supernetworks.org/pages/blog/never-a-boring-ssl)
- [JA4 specification](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
