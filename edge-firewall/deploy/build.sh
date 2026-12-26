#!/bin/sh
# Builds a static wfw for Linux: sh deploy/build.sh [version] [outdir]
set -eu
cd "$(dirname "$0")/.."
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
out=${2:-dist}
mkdir -p "$out"
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X github.com/dwildman86/wildye-firewall/internal/edge.Version=$version" \
		-o "$out/wfw-linux-$arch" ./cmd/wfw
done
(cd "$out" && sha256sum wfw-linux-* > SHA256SUMS)
echo "built $version in $out"
