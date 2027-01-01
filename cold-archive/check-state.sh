#!/usr/bin/env bash
# Verification & before/after harness for the "mostly-dormant control plane + resident mihomo-slim" architecture.
# Captures systemd status, nftables presence, /proc/<pid>/status VmRSS, and one cold obsidianctl wake test.

set -euo pipefail

export PATH="/usr/local/go/bin:$PATH"

REPORT_DIR="/home/entropy/obsidian-slim-export/cold-archive/report-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$REPORT_DIR"

echo "=== before-harness: capturing systemd + nftables + VmRSS state ==="
echo "Report directory: $REPORT_DIR"

# 1. systemctl status / is-enabled
echo "--- systemctl is-enabled obsidiand.socket ---"
systemctl is-enabled obsidiand.socket > "$REPORT_DIR/is-enabled-obsidiand-socket.txt" 2>&1 || true

echo "--- systemctl is-enabled obsidiand.service ---"
systemctl is-enabled obsidiand.service > "$REPORT_DIR/is-enabled-obsidiand-service.txt" 2>&1 || true

echo "--- systemctl is-enabled mihomo-slim.service ---"
systemctl is-enabled mihomo-slim.service > "$REPORT_DIR/is-enabled-miho-mo-slim-service.txt" 2>&1 || true

echo "--- systemctl status obsidiand.socket ---"
systemctl status obsidiand.socket --no-pager -l > "$REPORT_DIR-status-obsidiand-socket.txt" 2>&1 || true

echo "--- systemctl status mihomo-slim.service ---"
systemctl status mihomo-slim.service --no-pager -l > "$REPORT_DIR-status-miho-mo-slim-service.txt" 2>&1 || true

# 2. nft list ruleset presence check
echo "--- nft list ruleset ---"
nft list ruleset > "$REPORT_DIR-nft-list-ruleset.txt" 2>&1 || true

echo "--- Check obsidian table present ---"
if command -v nft >/dev/null 2>&1; then
  nft list tables > "$REPORT_DIR-nft-lists-tables.txt" 2>&1 || true
  if nft list tables | grep -q obsidian; then
    echo "obsidian table: PRESENT" > "$REPORT_DIR-nft-obsidian-present.txt"
  else
    echo "obsidian table: ABSENT" > "$REPORT_DIR-nft-obsidian-present.txt"
  fi
fi

# 3. /proc/<pid>/status VmRSS sampling for mihomo-slim and obsidiand
echo "--- VmRSS sampling for mihomo-slim ---"
MIHOMO_PID=$(pgrep -f "mihomo-slim" | head -1 || true)
if [ -n "$MIHOMO_PID" ]; then
  cat /proc/$MIHOMO_PID/status | grep VmRSS > "$REPORT_DIR-vmRSS-miho-mo-slim.txt" 2>&1 || true
  echo "mihomo-slim PID=$MIHOMO_PID VmRSS:" >> "$REPORT_DIR-vmRSS-miho-mo-slim.txt"
  cat /proc/$MIHOMO_PID/status | grep VmRSS >> "$REPORT_DIR-vmRSS-miho-mo-slim.txt" 2>&1 || true
else
  echo "mihomo-slim: not running" > "$REPORT_DIR-vmRSS-miho-mo-slim.txt"
fi

echo "--- VmRSS sampling for obsidiand ---"
OBSIDIAND_PID=$(pgrep -f "obsidiand" | head -1 || true)
if [ -n "$OBSIDIAND_PID" ]; then
  cat /proc/$OBSIDIAND_PID/status | grep VmRSS > "$REPORT_DIR-vmRSS-obsidiand.txt" 2>&1 || true
  echo "obsidiand PID=$OBSIDIAND_PID VmRSS:" >> "$REPORT_DIR-vmRSS-obsidiand.txt"
  cat /proc/$OBSIDIAND_PID/status | grep VmRSS >> "$REPORT_DIR-vmRSS-obsidiand.txt" 2>&1 || true
else
  echo "obsidiand: not running" > "$REPORT_DIR-vmRSS-obsidiand.txt"
fi

# 4. One cold obsidianctl wake test + log check (journalctl)
echo "--- obsidianctl wake test ---"
OBSIDIANCTL=$(which obsidianctl 2>/dev/null || command -v obsidianctl 2>/dev/null || true)
if [ -n "$OBSIDIANCTL" ]; then
  # Query status via the socket; if socket is inactive, this should re-activate obsidiand
  timeout 10 "$OBSIDIANCTL" status 2>&1 | head -20 > "$REPORT_DIR-obsidianctl-status.txt" 2>&1 || true
  # Check journalctl for panics/FD growth on this activation
  journalctl -u obsidiand.service --no-pager -n 50 --since "5 minutes ago" 2>&1 | grep -i -E "panic|error|fd|fd growth|FD" > "$REPORT_DIR-journalctl-panics.txt" 2>&1 || true
else
  echo "obsidianctl: not found, skipping wake test" > "$REPORT_DIR-obsidianctl-status.txt"
fi

echo ""
echo "=== Report written to: $REPORT_DIR ==="
echo "=== Summary ==="
echo "  - systemctl is-enabled: obsidiand.socket, obsidiand.service, mihomo-slim.service"
echo "  - nft list ruleset: obsidian table presence"
echo "  - /proc/<pid>/status VmRSS: mihomo-slim, obsidiand"
echo "  - obsidianctl wake test + journalctl for panics/FD growth"
echo ""
echo "Rollback / next phase: run the same script after changes to capture delta."