#!/usr/bin/env bash
set -euo pipefail

pilot=target/x86_64-unknown-linux-musl/release/pilot
package=pilot-linux-x86_64
headers=$(readelf -lW "$pilot")
dynamic=$(readelf -dW "$pilot")
if grep -q INTERP <<< "$headers" || grep -q NEEDED <<< "$dynamic"; then
  exit 1
fi
"$pilot" version
mkdir -p "dist/$package"
install -m 0755 "$pilot" "dist/$package/pilot"
install -m 0644 install/pilot.service "dist/$package/pilot.service"
install -m 0644 install/attestation-roots.pem "dist/$package/attestation-roots.pem"
(cd "dist/$package" && sha256sum pilot pilot.service attestation-roots.pem > SHA256SUMS)
tar -czf "dist/$package.tar.gz" -C dist "$package"
(cd dist && sha256sum "$package.tar.gz" > SHA256SUMS)
