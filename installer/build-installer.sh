#!/usr/bin/env bash
set -euo pipefail

STAGE="${1:-/tmp/obsidian-stage}"
BUNDLE_SHA="${2:-}"
OUT_DIR="${3:-.}"

echo "=== Creating self-extracting obsidian-installer.run ==="

mkdir -p "$OUT_DIR"

# Use the pre-built bundle tar.gz from STAGE
if [ -f "$STAGE/bundle.tar.gz" ]; then
    cp "$STAGE/bundle.tar.gz" /tmp/bundle.tar.gz
else
    echo "FAIL: $STAGE/bundle.tar.gz not found"
    exit 1
fi

# If BUNDLE_SHA not provided, compute it
if [ -z "$BUNDLE_SHA" ]; then
    BUNDLE_SHA="$(sha256sum /tmp/bundle.tar.gz | awk '{print $1}')"
fi

# Create the self-extracting script
cat > "$OUT_DIR/obsidian-installer.run" << 'INSTALLER_EOF'
#!/usr/bin/env bash
set -euo pipefail
CMD="${1:-verify}"
EXPECTED_BUNDLE_SHA="__EXPECTED_BUNDLE_SHA__"
MIHOMO_BIN_SHA256="ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5"
MIHOMO_GZ_SHA256="259348208d22a06ca71730083a1a2670d7c705c3a1ea7eca4edccc635cf59e66"
MIHOMO_PATCH_SHA256="427cd8cd5ab849452b40922e2337bc23f37dac6141d9fc75ee45cb9c11115af5"

TMP_DIR="$(mktemp -d /tmp/obsidian-run.XXXXXX)"
chmod 0700 "$TMP_DIR"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

extract_and_verify() {
  local line
  line="$(awk '/^__ARCHIVE_BELOW__$/{print NR + 1; exit 0;}' "$0")"
  tail -n +"$line" "$0" > "$TMP_DIR/bundle.tar.gz"
  echo "$EXPECTED_BUNDLE_SHA  $TMP_DIR/bundle.tar.gz" | sha256sum -c -
  mkdir -p "$TMP_DIR/extracted"
  tar --no-same-owner -xzf "$TMP_DIR/bundle.tar.gz" -C "$TMP_DIR/extracted"
  (cd "$TMP_DIR/extracted" && sha256sum -c MANIFEST.SHA256)
  if [ -f "$TMP_DIR/extracted/mihomo.SHA256SUMS" ]; then
    grep -Fq "$MIHOMO_BIN_SHA256" "$TMP_DIR/extracted/mihomo.SHA256SUMS"
    grep -Fq "$MIHOMO_GZ_SHA256" "$TMP_DIR/extracted/mihomo.SHA256SUMS"
    grep -Fq "$MIHOMO_PATCH_SHA256" "$TMP_DIR/extracted/mihomo.SHA256SUMS"
  fi
}

case "$CMD" in
  verify)
    extract_and_verify
    test -x "$TMP_DIR/extracted/bin/obsidiand"
    test -x "$TMP_DIR/extracted/bin/obsidianctl"
    test -x "$TMP_DIR/extracted/bin/obsidian-adapter"
    echo "VERIFY_OK"
    ;;
  install)
    extract_and_verify
    "$TMP_DIR/extracted/install.sh"
    ;;
  uninstall)
    extract_and_verify
    "$TMP_DIR/extracted/uninstall.sh"
    ;;
  *)
    echo "Usage: $0 {verify|install|uninstall}" >&2
    exit 2
    ;;
esac
exit 0
__ARCHIVE_BELOW__
INSTALLER_EOF

# Replace placeholder with actual bundle SHA
sed -i "s/__EXPECTED_BUNDLE_SHA__/$BUNDLE_SHA/" "$OUT_DIR/obsidian-installer.run"

# Append the bundle tar.gz data
cat /tmp/bundle.tar.gz >> "$OUT_DIR/obsidian-installer.run"

chmod 0700 "$OUT_DIR/obsidian-installer.run"

# Verify self-extraction works
rm -rf /tmp/test-extract
mkdir -p /tmp/test-extract
line="$(awk '/^__ARCHIVE_BELOW__$/{print NR + 1; exit 0;}' "$OUT_DIR/obsidian-installer.run")"
tail -n +"$line" "$OUT_DIR/obsidian-installer.run" | tar xz -C /tmp/test-extract
if [ -d /tmp/test-extract/bin ] || [ -d /tmp/test-extract/bundle ]; then
    echo "PASS: Self-extracting installer works"
else
    echo "FAIL: Self-extraction failed"
    exit 1
fi

# Print installer info
sha256sum "$OUT_DIR/obsidian-installer.run" | tee "$OUT_DIR/obsidian-installer.run.sha256"
echo "obsidian-installer.run size: $(wc -c < "$OUT_DIR/obsidian-installer.run") bytes"
