#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

if [ "${RUN_LOOPBACK_TESTS:-0}" = 1 ]; then
    cargo test --workspace -- --ignored
fi

if [ "${SKIP_IOS:-0}" != 1 ]; then
    ./scripts/build-ios-core.sh
    ./scripts/generate-ios.sh
    plutil -lint         ios/BoringSuccessVPN/BoringSuccessVPN.entitlements         ios/PacketTunnel/PacketTunnel.entitlements         ios/PacketTunnel/Info.plist
    xcodebuild \
        -project ios/BoringSuccessVPN.xcodeproj \
        -scheme BoringSuccessVPN \
        -destination 'generic/platform=iOS' \
        -configuration Debug \
        -derivedDataPath "${TMPDIR:-/tmp}/goodboring-derived" \
        CODE_SIGNING_ALLOWED=NO \
        DEVELOPMENT_TEAM= \
        build
fi
