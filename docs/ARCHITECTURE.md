# Architecture

## Intended protected flow

```text
Application TLS
    │  malformed interception leaf + authenticated origin chain
    ▼
GoodBoring local TLS endpoint       ← per-process ECDSA key
    │  plaintext exists only in bounded extension memory
    ▼
Rustls client + WebPKI verification ← chain, hostname, time; optional CRLs
    │  independent of Apple's vulnerable bridge
    ▼
Origin server
```

The local endpoint does not repair the application TLS stack. Its security comes
from keeping that leg inside the extension and ensuring no untrusted network peer
can substitute for the endpoint. The upstream leg must never use
`Network.framework`/`URLSession` on an unpatched device.

## Components

### `goodboring-core`

- `client_hello`: bounded TLS record reassembly and strict ClientHello parser.
  ALPN remains raw bytes. JA4 ignores GREASE and follows the published sorting,
  SNI/ALPN exclusion, and signature-algorithm rules.
- `policy`: Strict/Balanced/Compatibility decisions, measured exact-JA4 rules,
  observation-only operation (all transport classes pass, including QUIC/DTLS and
  unknown TCP), and bounded SNI + JA4 learning. Records expire in seven days,
  clear on OS changes, and never automatically downgrade a key that previously
  completed MITM.
- `upstream`: Mozilla Web PKI roots, optional additional roots and CRLs, safe TLS
  protocol versions, and standard server-name verification.
- `tls12`: bounded passive ServerHello/Certificate parsing. TLS 1.2 passthrough
  bytes are withheld until every presented certificate parses as DER. TLS 1.3 is
  returned to policy because its certificates are encrypted.
- `boringfail`: per-process key generation, targeted DER validity corruption,
  bounded origin chains, and a custom Rustls certificate resolver.

### `goodboring-proxy`

A host-side CONNECT adapter used to exercise core behavior. It reads a bounded
CONNECT header, sniffs the ClientHello, applies policy, and validates upstream
before starting the local TLS handshake. Bytes consumed by sniffing are replayed
into either Rustls or an explicitly approved direct connection.

An aborted local handshake is never replayed mid-handshake. A future retry is
learned only when all of these are true:

1. The administrator enabled this compatibility feature.
2. The upstream handshake was fully authenticated.
3. The local peer sent a certificate-related alert.
4. SNI and JA4 match the cached entry and the selected mode permits it.

Any upstream validation error removes matching retry state and closes the flow.

### iOS packet engine

The app installs a `NETunnelProviderProtocol` and provides start/stop controls.
The extension installs explicit IPv4/IPv6 default included routes plus
LAN/multicast excluded routes and DNS settings, then starts a current-thread Rust
runtime through a C ABI. `includeAllNetworks` and `enforceRoutes` are deliberately
left off: on patched iOS 27.3.1 they caused `NECP drop` and zero TCP packets reached
utun in the VM. This keeps routing usable, but system-scoped flows outside the
default route are only best-effort coverage rather than guaranteed capture.

1. Swift `readPackets` sends bounded raw IP packets to Rust.
2. `netstack-smoltcp` converts TCP flows into Tokio streams and emits response IP
   packets through a C callback to `writePackets`.
3. TCP uses the same ClientHello, learning, passthrough, and interception policy
   as the host implementation. A semaphore bounds active TCP connections.
4. Every UDP datagram is checked independently for QUIC Initial or DTLS
   ClientHello candidates. No first-packet allow decision is reused, so STUN/RTP
   cannot whitelist a later DTLS hello on the same 5-tuple.
5. Other UDP traffic uses bounded NAT sessions with bounded outbound queues.
   Suspected QUIC/DTLS flows drop in Strict/Balanced and pass only when the
   Compatibility policy permits them.
6. The packet-level test suite verifies a real TCP SYN produces SYN-ACK through
   the callback. It does not replace physical-device routing tests.

Remaining data-plane work includes QUIC Initial decryption, DTLS fingerprinting
and passive certificate checks, persistent policy storage, and memory
measurements on target devices. IPv4/IPv6 fragment reassembly and passive TLS 1.2
inspection are implemented and covered by packet/unit tests.

## Platform constraint

TN3120 identifies local packet reinjection/proxy hosting as unsupported
`NEPacketTunnelProvider` behavior. `NEAppProxyProvider` has flow-level APIs but is
a per-app/managed deployment model and needs separate evaluation. Content filters
can allow/drop flows but are not general TLS-terminating proxies. Therefore no
App Store or system-wide non-MDM compatibility claim is made.

## Trust maintenance

The core currently uses the `webpki-roots` release bundled at build time. A
production version needs authenticated root-bundle updates, rollback protection,
revocation/CT policy analysis, and tests for expired, revoked, wrong-host,
incomplete-chain, and malformed-origin certificates. “Stronger ciphers” alone do
not provide validation parity with `SecTrust`.
