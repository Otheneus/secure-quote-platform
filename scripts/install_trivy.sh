#!/usr/bin/env bash
# Install a pinned Trivy release binary after checking it against the release checksums.
set -euo pipefail
V=${TRIVY_VERSION:-0.77.0}
D=$(mktemp -d)
base=https://github.com/aquasecurity/trivy/releases/download/v$V
curl -sSfL -o "$D/trivy.tgz" "$base/trivy_${V}_Linux-64bit.tar.gz"
curl -sSfL -o "$D/sums" "$base/trivy_${V}_checksums.txt"
want=$(grep " trivy_${V}_Linux-64bit.tar.gz\$" "$D/sums" | cut -d' ' -f1)
echo "$want  $D/trivy.tgz" | sha256sum -c -
tar -xzf "$D/trivy.tgz" -C "$D" trivy
install -m 0755 "$D/trivy" "${BIN_DIR:-/usr/local/bin}/trivy"
trivy --version
