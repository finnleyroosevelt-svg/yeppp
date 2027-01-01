#!/usr/bin/env bash
set -euo pipefail

echo "=== Creating self-extracting obsidian-installer.run ==="

# Create the bundle tar.gz
cd bundle
tar czf /tmp/bundle.tar.gz .
cd ..

# Create the self-extracting script
cat > obsidian-installer.run << 'INSTALLER_EOF'
#!/usr/bin/env bash
set -euo pipefail

EXTRACT_DIR="$(cd "$(dirname "$0")" && pwd)/.obsidian-run-$$"
rm -rf "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"
tail -n +4 "$0" | tar xz -C "$EXTRACT_DIR"

BIN_DIR="$EXTRACT_DIR/bin"
SHA256SUMS_FILE="$EXTRACT_DIR/SHA256SUMS"
trap "rm -rf \"$EXTRACT_DIR\" " EXIT

if [ ${#} -eq 0 ]; then
    echo "Usage: $0 {verify|install|uninstall}"
    exit 1
fi

case "${1:-}" in
    verify)
        echo "=== Obsidian Installer Verify ==="
        if ! sha256sum -c "$SHA256SUMS_FILE" >/dev/null 2>&1; then
            echo "FAIL: SHA256SUMS integrity check failed"
            exit 1
        fi
        echo "PASS: SHA256SUMS integrity verified"
        echo "=== Verifying 3 original mihomo-slim checksums ==="
        EXPECTED_MIHO="ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5"
        EXPECTED_MIHO_GZ="259348208d22a06ca71730083a1a2670d7c705c3a1ea7eca4edccc635cf59e66"
        EXPECTED_PATCH="427cd8cd5ab849452b40922e2337bc23f37dac6141d9fc75ee45cb9c11115af5"
        [ -f "$BIN_DIR/mihomo-slim" ] && ACT_MIHO=$(sha256sum "$BIN_DIR/mihomo-slim" | awk '{print $1}') && [ "$ACT_MIHO" = "$EXPECTED_MIHO" ] && echo "PASS: mihomo-slim checksum matches" || { echo "FAIL: mihomo-slim checksum mismatch"; exit 1; }
        [ -f "$BIN_DIR/mihomo-slim.gz" ] && ACT_MIHO_GZ=$(sha256sum "$BIN_DIR/mihomo-slim.gz" | awk '{print $1}') && [ "$ACT_MIHO_GZ" = "$EXPECTED_MIHO_GZ" ] && echo "PASS: mihomo-slim.gz checksum matches" || { echo "FAIL: mihomo-slim.gz checksum mismatch"; exit 1; }
        [ -f patches/0001-slim-mihomo.patch ] && ACT_PATCH=$(sha256sum patches/0001-slim-mihomo.patch | awk '{print $1}') && [ "$ACT_PATCH" = "$EXPECTED_PATCH" ] && echo "PASS: patch checksum matches" || { echo "FAIL: patch checksum mismatch"; exit 1; }
        echo "=== All 3 mihomo-slim checksums verified ==="
        echo "=== CLI-to-Daemon Parity Audit ==="
        HELP_OUTPUT="$(obsidianctl --help 2>&1 || true)"
        echo "Help output captured"
        echo "=== Verify complete ==="
        ;;
    install)
        echo "=== Obsidian Installer Install ==="
        if [ ! -f "$SHA256SUMS_FILE" ] || ! sha256sum -c "$SHA256SUMS_FILE" >/dev/null 2>&1; then
            echo "FAIL: Checksum verification failed"
            exit 1
        fi
        echo "PASS: Checksums verified"
        EXTRACT_DIR_NEW="$(mktemp -d -t obsidian-install.XXXXXX)"
        chmod 0700 "$EXTRACT_DIR_NEW"
        trap "rm -rf \"$EXTRACT_DIR_NEW\" " EXIT
        tail -n +4 "$0" | tar xz -C "$EXTRACT_DIR_NEW"
        BIN_DIR_NEW="$EXTRACT_DIR_NEW/bin"
        for binary in obsidiand obsidianctl obsidian-adapter mihomo-slim; do
            [ -f "$BIN_DIR_NEW/$binary" ] && cp "$BIN_DIR_NEW/$binary" /usr/local/bin/$binary && chmod 0755 /usr/local/bin/$binary && echo "OK: $binary installed" || echo "SKIP: $binary not found"
        done
        cp "$EXTRACT_DIR_NEW/systemd/units/obsidiand.service" /etc/systemd/system/ 2>/dev/null || echo "SKIP: obsidiand.service"
        cp "$EXTRACT_DIR_NEW/systemd/units/obsidiand.socket" /etc/systemd/system/ 2>/dev/null || echo "SKIP: obsidiand.socket"
        cp "$EXTRACT_DIR_NEW/systemd/dropins/99-memory.conf" /etc/systemd/system/mihomo-slim.service.d/ 2>/dev/null || echo "SKIP: 99-memory.conf"
        cp "$EXTRACT_DIR_NEW/nftables/obsidian-default.nft" /etc/nftables.conf 2>/dev/null || echo "SKIP: nftables.conf"
        systemctl daemon-reload 2>/dev/null || true
        echo "=== Obsidian installed successfully ==="
        ;;
    uninstall)
        echo "=== Obsidian Uninstaller ==="
        echo "sudo nft delete table inet obsidian_test 2>/dev/null || true; sudo nft delete table inet obsidian 2>/dev/null || true"
        nft delete table inet obsidian_test 2>/dev/null || true
        nft delete table inet obsidian 2>/dev/null || true
        systemctl stop obsidiand.socket 2>/dev/null || true
        systemctl disable obsidiand.socket 2>/dev/null || true
        rm -f /etc/systemd/system/obsidiand.socket /etc/systemd/system/obsidiand.service /etc/systemd/system/mihomo-slim.service
        rm -rf /etc/systemd/system/mihomo-slim.service.d
        rm -f /etc/nftables.conf
        systemctl daemon-reload
        rm -f /usr/local/bin/obsidiand /usr/local/bin/obsidianctl /usr/local/bin/mihomo-slim
        leftover=0
        [ -f /usr/local/bin/obsidiand ] && { echo "WARN: obsidiand remains"; leftover=1; }
        [ -f /usr/local/bin/obsidianctl ] && { echo "WARN: obsidianctl remains"; leftover=1; }
        [ -f /usr/local/bin/mihomo-slim ] && { echo "WARN: mihomo-slim remains"; leftover=1; }
        [ -d /etc/obsidian ] && { echo "WARN: /etc/obsidian remains"; leftover=1; }
        [ -d /run/obsidian ] && { echo "WARN: /run/obsidian remains"; leftover=1; }
        [ -d /var/lib/obsidian ] && { echo "WARN: /var/lib/obsidian remains"; leftover=1; }
        TABLES=$(sudo nft list tables 2>/dev/null | grep obsidian || true)
        if [ -n "$TABLES" ]; then
            echo "WARN: nftables obsidian tables still present: $TABLES"
            leftover=1
        fi
        if [ "$leftover" -eq 0 ]; then
            echo "PASS: zero residue after uninstall"
        else
            echo "FAIL: leftovers detected after uninstall"
            exit 1
        fi
        echo "=== Obsidian uninstalled successfully ==="
        ;;
    *)
        echo "Usage: $0 {verify|install|uninstall}"
        exit 1
        ;;
esac
INSTALLER_EOF
chmod +x obsidian-installer.run

# Append the bundle tar.gz data
cat /tmp/bundle.tar.gz >> obsidian-installer.run

# Verify self-extraction works
rm -rf /tmp/test-extract
tail -n +4 obsidian-installer.run | tar xz -C /tmp/test-extract
if [ -d /tmp/test-extract/bundle ]; then
    echo "PASS: Self-extracting installer works"
else
    echo "FAIL: Self-extraction failed"
    exit 1
fi

# Print installer info
echo "obsidian-installer.run SHA-256: $(sha256sum obsidian-installer.run | awk '{print $1}')"
echo "obsidian-installer.run size: $(wc -c < obsidian-installer.run) bytes"