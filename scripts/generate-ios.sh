#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
command -v xcodegen >/dev/null || {
    echo "Install XcodeGen first (for example: brew install xcodegen)" >&2
    exit 1
}
xcodegen \
    --spec ios/project.yml \
    --project ios \
    --project-root ios \
    --cache-path "${TMPDIR:-/tmp}/goodboring-xcodegen-cache"
echo "Generated ios/BoringSuccessVPN.xcodeproj"
