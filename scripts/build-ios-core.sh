#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

TOOLCHAIN="${IOS_RUST_TOOLCHAIN:-1.100.1}"
if command -v rustup >/dev/null 2>&1; then
    RUSTUP=$(command -v rustup)
elif [ -x "$HOME/.cargo/bin/rustup" ]; then
    RUSTUP="$HOME/.cargo/bin/rustup"
else
    echo "rustup is required. Install it from https://rustup.rs/ first." >&2
    exit 1
fi

"$RUSTUP" toolchain install "$TOOLCHAIN" --profile minimal
"$RUSTUP" target add --toolchain "$TOOLCHAIN" aarch64-apple-ios aarch64-apple-ios-sim

for TARGET in aarch64-apple-ios aarch64-apple-ios-sim; do
    "$RUSTUP" run "$TOOLCHAIN" cargo clean --release -p ring --target "$TARGET"
    IPHONEOS_DEPLOYMENT_TARGET=16.0 "$RUSTUP" run "$TOOLCHAIN" cargo build \
        -p goodboring-tunnel \
        --release \
        --target "$TARGET"
done

mkdir -p ios/Frameworks
python3 - <<'PY'
import shutil
shutil.rmtree("ios/Frameworks/GoodBoringCore.xcframework", ignore_errors=True)
PY
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libgoodboring_tunnel.a \
    -headers crates/goodboring-tunnel/include \
    -library target/aarch64-apple-ios-sim/release/libgoodboring_tunnel.a \
    -headers crates/goodboring-tunnel/include \
    -output ios/Frameworks/GoodBoringCore.xcframework
plutil -lint ios/Frameworks/GoodBoringCore.xcframework/Info.plist
