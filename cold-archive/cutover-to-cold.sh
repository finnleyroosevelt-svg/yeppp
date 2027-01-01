#!/usr/bin/env bash
# Cutover script: moves verified artifacts to cold storage after checksum check.
# Does NOT delete anything. Older artifacts are archived under cold-archive/cold/
# with timestamps; checksums are freshly written to SHA256SUMS in the cold dir.

set -euo pipefail

EXPORT_ROOT="${EXPORT_ROOT:-/home/entropy/obsidian-slim-export}"
COLD_ROOT="${EXPORT_ROOT}/cold-archive/cold"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

echo "=== Cold-archive staging check ==="
bash "${EXPORT_ROOT}/cold-archive/checksums.sh"

echo ""
echo "=== Cutover: moving verified artifacts to ${COLD_ROOT}/${TIMESTAMP} ==="
mkdir -p "${COLD_ROOT}/${TIMESTAMP}/binary"
mkdir -p "${COLD_ROOT}/${TIMESTAMP}/patch"

cp -a "${EXPORT_ROOT}/binary/mihomo-slim" "${COLD_ROOT}/${TIMESTAMP}/binary/mihomo-slim"
cp -a "${EXPORT_ROOT}/binary/mihomo-slim.gz" "${COLD_ROOT}/${TIMESTAMP}/binary/mihomo-slim.gz"
cp -a "${EXPORT_ROOT}/patch/0001-slim-mihomo.patch" "${COLD_ROOT}/${TIMESTAMP}/patch/0001-slim-mihomo.patch"

python3 -c '
import hashlib, os, sys

base = "'"${COLD_ROOT}/${TIMESTAMP}"'"
pairs = [
    ("binary/mihomo-slim", "mihomo-slim"),
    ("binary/mihomo-slim.gz", "mihomo-slim.gz"),
    ("patch/0001-slim-mihomo.patch", "0001-slim-mihomo.patch"),
]

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

lines = []
for old, new in pairs:
    p = os.path.join(base, old)
    lines.append(f"{sha256(p)}  {new}")
with open(os.path.join(base, "SHA256SUMS"), "w") as f:
    f.write("\n".join(lines) + "\n")
'

echo "=== Verify cold-archive copy checksums ==="
cd "${COLD_ROOT}/${TIMESTAMP}"
sha256sum -c SHA256SUMS

echo ""
echo "=== Cold archive ready at: ${COLD_ROOT}/${TIMESTAMP} ==="
echo "Rollback: copy artefacts back from this directory into ${EXPORT_ROOT}/."
echo "To recover: no files were deleted."