#!/usr/bin/env bash
# Downloads the pinned OpenTelemetry Java agent from Maven Central and verifies its SHA-256 (published
# alongside it). Output: infrastructure/otel/agent/opentelemetry-javaagent.jar (not committed).
set -euo pipefail
VERSION=2.34.0
URL="https://repo1.maven.org/maven2/io/opentelemetry/javaagent/opentelemetry-javaagent/$VERSION/opentelemetry-javaagent-$VERSION.jar"
DIR="$(cd "$(dirname "$0")" && pwd)/agent"
mkdir -p "$DIR"
curl -fsSL -o "$DIR/agent.jar.tmp" "$URL"
expected="$(curl -fsSL "$URL.sha256" | cut -c1-64)"
if command -v sha256sum >/dev/null; then actual="$(sha256sum "$DIR/agent.jar.tmp" | cut -c1-64)"; else actual="$(shasum -a 256 "$DIR/agent.jar.tmp" | cut -c1-64)"; fi
[ "$expected" = "$actual" ] || { rm -f "$DIR/agent.jar.tmp"; echo "checksum mismatch for $URL" >&2; exit 1; }
mv "$DIR/agent.jar.tmp" "$DIR/opentelemetry-javaagent.jar"
echo "OpenTelemetry Java agent $VERSION verified: $DIR/opentelemetry-javaagent.jar"
