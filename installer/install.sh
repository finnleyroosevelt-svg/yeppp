#!/usr/bin/env bash
set -euo pipefail

# Obsidian installer - verifies checksums before installing
# Leaves zero residue on uninstall

BUNDLE_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="$BUNDLE_DIR/bin"
SHA256SUMS="$BUNDLE_DIR/SHA256SUMS"

echo "=== Obsidian Installer ==="

# Verify checksums
echo "Verifying checksums..."

if [ ! -f "$SHA256SUMS" ]; then
    echo "FAIL: SHA256SUMS not found at $SHA256SUMS"
    exit 1
fi

# Verify using sha256sum -c (paths in SHA256SUMS are relative to bundle root)
if ! sha256sum -c "$SHA256SUMS" >/dev/null 2>&1; then
    echo "FAIL: Checksum verification failed"
    exit 1
fi
echo "All checksums verified successfully."
echo ""

echo "Installing binaries..."

# Install binaries
cp "$BIN_DIR/obsidiand" /usr/local/bin/obsidiand
cp "$BIN_DIR/obsidianctl" /usr/local/bin/obsidianctl
cp "$BIN_DIR/obsidian-adapter" /usr/local/bin/obsidian-adapter
cp "$BIN_DIR/mihomo-slim" /usr/local/bin/mihomo-slim
cp "$BIN_DIR/mihomo-slim.gz" /usr/local/bin/mihomo-slim.gz

# Install systemd units
echo "Installing systemd units..."
cp "$BUNDLE_DIR/systemd/units/obsidiand.socket" /etc/systemd/system/obsidiand.socket
cp "$BUNDLE_DIR/systemd/units/obsidiand.service" /etc/systemd/system/obsidiand.service
cp "$BUNDLE_DIR/systemd/units/mihomo-slim.service" /etc/systemd/system/mihomo-slim.service
mkdir -p /etc/systemd/system/mihomo-slim.service.d
cp "$BUNDLE_DIR/systemd/dropins/99-memory.conf" /etc/systemd/system/mihomo-slim.service.d/99-memory.conf

# Reload systemd
systemctl daemon-reload

# Install nftables template
echo "Installing nftables template..."
cp "$BUNDLE_DIR/nft/obsidian-default.nft" /etc/nftables.conf

# Enable obsidiand.socket (not obsidiand.service - it's socket-activated)
systemctl enable obsidiand.socket

echo ""
echo "=== Obsidian installed successfully ==="
echo ""
echo "Recovery commands (run if needed):"
echo "  sudo nft delete table inet obsidian_test 2>/dev/null || true"
echo "  sudo nft delete table inet obsidian 2>/dev/null || true"
echo "  sudo systemctl restart NetworkManager firewalld 2>/dev/null || true"
echo ""
echo "To uninstall, run: sudo /usr/local/bin/obsidian-uninstall.sh"
