# Threat model

## In scope

- An on-path attacker attempting the malformed-leaf technique against an
  unpatched Apple TLS client.
- Accidental fail-open behavior in proxy fallback logic.
- Cross-application fallback sharing caused by destination-only caches.
- Memory exhaustion from oversized handshake headers or unbounded flow state.
- Local-network attackers when a separately authenticated full tunnel is used.

## Out of scope or only partially covered

- Vulnerabilities in apps' independent TLS/QUIC implementations.
- Malicious destinations, compromised trusted roots, device compromise, and
  attacks outside the network.
- Apple/system flows that occur before tunnel startup, during restart, or outside
  the explicit default routes. `includeAllNetworks` and `enforceRoutes` are
  disabled because they caused NECP packet drops on patched iOS 27.3.1, so
  system-scoped flows are best-effort coverage rather than guaranteed capture.
  Local-network, multicast, and Xcode device-communication traffic is
  deliberately excluded to keep inbound LAN debugging usable. APNs/cellular
  exclusion flags are currently inactive while `includeAllNetworks` is off, and
  Balanced DTLS media flows are additional unprotected compatibility exceptions.
- Traffic deliberately passed through for mTLS, compatibility, or pinning.
- Certificate pinning behavior in every app. Pinning based on an already
  sanitized `SecTrust` chain needs specific real-device testing.

## Security invariants

1. No upstream validation failure creates or preserves automatic passthrough.
2. Recognized non-TLS passes; malformed TLS and unknown/Apple QUIC drop in Strict mode.
3. No origin chain is trusted merely because it was fetched; it must come from a
   validated upstream session.
4. No malformed leaf or private key is persisted as a system trust anchor.
5. No bypass is global by domain alone.
6. No unavailable iOS data plane produces a connected/protected UI state.
7. All handshake and bypass-cache structures have explicit bounds.

## Residual downgrade risk

The optional learned bypass proves only that one previous upstream connection was
valid. It cannot authenticate a later direct connection. Learning expires after
seven days, is scoped by SNI + JA4, and clears when the OS version changes. Consequently it is a
compatibility escape hatch and should remain off for high-risk use.
