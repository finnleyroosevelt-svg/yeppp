#!/usr/bin/env bash
# Cold-archive staging check: verify checksums of verified artifacts
# before moving them to cold storage.
# Run from the project root or with paths adjusted.

set -euo pipefail

export PATH="/usr/local/go/bin:$PATH"

# Artifact paths (relative to export root)
EXPORT_ROOT="${EXPORT_ROOT:-/home/entropy/obsidian-slim-export}"
BINARY_DIR="${EXPORT_ROOT}/binary"
PATCH_DIR="${EXPORT_ROOT}/patch"

# Expected checksums
EXPECTED_BIN_SHA="ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5"
EXPECTED_PATCH_SHA="427cd8cd5ab849452b40922e2337bc23f37dac6141d9fc75ee45cb9c11115af5"
EXPECTED_GZ_SHA="259348208d22a06ca71730083a1a2670d7c705c3a1ea7eca4edccc635cf59e66"

fail=0

echo "=== Checking binary SHA-256 ==="
actual_bin=$(sha256sum "${BINARY_DIR}/mihomo-slim" | awk '{print $1}')
if [ "$actual_bin" != "$EXPECTED_BIN_SHA" ]; then
  echo "FAIL: mihomo-slim SHA-256 mismatch: got ${actual_bin}, expected ${EXPECTED_BIN_SHA}"
  fail=1
else
  echo "OK: mihomo-slim SHA-256 matches"
fi

echo "=== Checking gz archive SHA-256 ==="
actual_gz=$(sha256sum "${BINARY_DIR}/mihomo-slim.gz" | awk '{print $1}')
if [ "$actual_gz" != "$EXPECTED_GZ_SHA" ]; then
  echo "FAIL: mihomo-slim.gz SHA-256 mismatch: got ${actual_gz}, expected ${EXPECTED_GZ_SHA}"
  fail=1
else
  echo "OK: mihomo-slim.gz SHA-256 matches"
fi

echo "=== Checking patch SHA-256 ==="
actual_patch=$(sha256sum "${PATCH_DIR}/0001-slim-mihomo.patch" | awk '{print $1}')
if [ "$actual_patch" != "$EXPECTED_PATCH_SHA" ]; then
  echo "FAIL: 0001-slim-mihomo.patch SHA-256 mismatch: got ${actual_patch}, expected ${EXPECTED_PATCH_SHA}"
  fail=1
else
  echo "OK: 0001-slim-mihomo.patch SHA-256 matches"
fi

echo ""
if [ "$fail" -eq 0 ]; then
  echo "All checksums OK — safe to cut over to cold storage."
else
  echo "Checksum verification FAILED — abort cutover, fix checksums first."
  exit 1
fi