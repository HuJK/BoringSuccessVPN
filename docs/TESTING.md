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
patched device. It does not validate acceptance on a vulnerable iOS release, every
learning path, revocation parity, memory ceilings, or device-wide leak resistance.
