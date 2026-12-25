# Validation plan

## Automated host checks

```sh
./scripts/verify.sh
RUN_LOOPBACK_TESTS=1 ./scripts/verify.sh
```

The ordinary suite validates fragmented ClientHello parsing, the official JA4
worked example, policy isolation, invalid roots, DER corruption, exact malformed
DER emission in TLS 1.2, rejection by normal Rustls, fragmented TLS 1.2 passive
inspection, malformed-chain blocking, and TLS 1.3 policy handoff. Loopback tests cover a
local CA origin, manual passthrough, and invalid-upstream behavior.

## Required real-device tests

Use only owned test devices and servers.

1. Confirm the unpatched device accepts the controlled malformed-leaf endpoint
   without installing a GoodBoring CA.
2. Confirm the same endpoint fails on a patched Apple device and a non-Apple
   WebPKI client.
3. Serve an invalid/wrong-host/expired upstream certificate. The app connection
   must fail and subsequent retries must not become direct.
4. Exercise TLS 1.2 and 1.3, fragmented ClientHello records, no SNI, ECH,
   non-443 TLS, STARTTLS, IPv4, and IPv6.
5. Verify UDP/443 is dropped and clients either fall back to protected TCP or
   fail visibly. Do not assume all apps support fallback.
6. Test mTLS, APNs, MDM, Keychain/Secure Enclave client identities, and TLS
   channel binding. Any bypass must be shown as unprotected.
7. Test pinned apps individually, including where the pin is evaluated.
8. Monitor jetsam, resident memory, CPU, battery, connection counts, DNS leaks,
   tunnel restart races, captive portals, boot, and network transitions.
9. Verify no private keys, plaintext payloads, or origin-chain cache files are
   written to persistent storage.

A successful real-device test demonstrates only the tested OS/app/protocol
combination; it is not proof of device-wide mitigation.


## Device smoke test — 2026-12-24

On a physical iPhone 16 Pro running iOS 27.3.1:

- A Release-signed app installed and the PacketTunnel started in Balanced mode.
- The tunnel remained running instead of receiving the earlier UserInitiated stop.
- RoamRun remained Ready for Xcode while the tunnel was active.
- `https://www.apple.com` loaded in Safari through the tunnel.

This validates basic startup, local-network bypass, and real packet forwarding on a
patched device. It is not a patched-client rejection test: the Safari result may
have included already-cached content. Patched-device contrast testing remains open.

## Unpatched-device VM test — 2026-12-26

On a vPhone 3.4.1 VM (`iPhone17,3`, iOS 27.0.1 build `24A446`, not fixed for
CVE-2026-114015), with the app locally signed as a research build:

- First start initially failed with `NEVPNErrorDomain` code 1. The app now reloads
  `NETunnelProviderManager` from preferences after saving and before calling
  `startVPNTunnel`; the tunnel then started.
- Balanced mode, observe-only off. PacketTunnel ran under the 50 MB jetsam limit
  (about 18–26 MiB resident during the smoke test).
- Safari loaded `https://www.apple.com` and `https://www.cloudflare.com` through
  the full tunnel while the counter log showed successful local handshakes.
- After Cloudflare loaded, counters were `tcp_intercepts=35`,
  `tcp_local_rejections=0`, `tcp_upstream_failures=13`, `udp_quic_blocked=28`,
  and `udp_passthrough_datagrams=43`. The non-zero `tcp_intercepts` value means
  the guest accepted the malformed-leaf chain and completed the local TLS
  handshake before forwarding to the validated origin.
- Navigating to `https://self-signed.badssl.com` failed in Safari as expected,
  and `tcp_upstream_failures` rose from 13 to 25. This confirms an invalid
  upstream certificate is blocked and does not turn into passthrough.

This is a VM smoke test, not proof of coverage of every system flow, mTLS,
pinning, revocation parity, or physical-device battery/memory behavior.
