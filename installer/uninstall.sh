#!/usr/bin/env bash
set -euo pipefail

echo "=== Obsidian Uninstaller ==="

echo "Removing nftables tables..."
nft delete table inet obsidian_test 2>/dev/null || true
nft delete table inet obsidian 2>/dev/null || true

echo "Removing systemd units..."
systemctl stop obsidiand.socket 2>/dev/null || true
systemctl disable obsidiand.socket 2>/dev/null || true
rm -f /etc/systemd/system/obsidiand.socket
rm -f /etc/systemd/system/obsidiand.service
rm -f /etc/systemd/system/mihomo-slim.service
rm -rf /etc/systemd/system/mihomo-slim.service.d
rm -f /etc/nftables.conf

systemctl daemon-reload

echo "Removing binaries..."
rm -f /usr/local/bin/obsidiand
rm -f /usr/local/bin/obsidianctl
rm -f /usr/local/bin/obsidian-adapter
rm -f /usr/local/bin/mihomo-slim
rm -f /usr/local/bin/mihomo-slim.gz
rm -f /usr/local/bin/obsidian-uninstall.sh

echo ""
echo "Zero residue check..."
if nft list tables 2>/dev/null | grep -q "obsidian\|obsidian_test"; then
    echo "WARN: obsidian nftables tables still present after uninstall"
else
    echo "OK: no obsidian nftables tables remain"
fi

if systemctl is-enabled obsidiand.socket 2>/dev/null | grep -q "enabled"; then
    echo "WARN: obsidiand.socket still enabled"
else
    echo "OK: obsidiand.socket no longer enabled"
fi

echo ""
echo "=== Obsidian uninstalled successfully ==="
echo "Recovery commands (run if needed):"
echo "  sudo nft delete table inet obsidian_test 2>/dev/null || true"
echo "  sudo nft delete table inet obsidian 2>/dev/null || true"
echo "  sudo systemctl restart NetworkManager firewalld 2>/dev/null || true"
