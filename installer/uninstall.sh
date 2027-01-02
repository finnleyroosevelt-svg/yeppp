#!/usr/bin/env bash
set -euo pipefail

DESTDIR="${DESTDIR:-}"; PREFIX="${PREFIX:-/usr}"
PURGE_DATA="${PURGE_DATA:-0}"

log()    { printf '[uninstall] %s\n' "$*"; }
warn()   { printf '[uninstall] WARN: %s\n' "$*" >&2; }
run()    { printf '+ %s\n' "$*"; "$@"; }
rmf() {
  if [ -e "$DESTDIR$1" ] || [ -L "$DESTDIR$1" ]; then
    run rm -f "$DESTDIR$1"
  fi
}

# --- single obsidian binary ------------------------------------------------
rmf "$PREFIX/bin/obsidian"

# only remove legacy symlinks if they point at obsidian
for n in obsidiand obsidianctl obsidian-adapter; do
  p="$DESTDIR$PREFIX/bin/$n"
  [ -L "$p" ] && [ "$(readlink "$p")" = "obsidian" ] && rm -f "$p"
done

# --- systemd units ---------------------------------------------------------
for u in obsidian.service obsidian.socket mihomo-slim.service; do
  rmf "/usr/lib/systemd/system/$u"
done
rm -rf "$DESTDIR/usr/lib/systemd/system/mihomo-slim.service.d" \
       "$DESTDIR/usr/lib/systemd/system/obsidian.service.d" 2>/dev/null || true
rmf "/etc/obsidian/obsidian-default.nft"
rmf "/usr/libexec/obsidian/mihomo"

# --- only touch the live system when not staging ---------------------------
if [ -z "$DESTDIR" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now obsidian.service obsidian.socket 2>/dev/null || true
    systemctl daemon-reload || true
  fi
  if [ "$PURGE_DATA" = 1 ]; then
    rm -rf /run/obsidian /var/lib/obsidian
  fi
  rm -rf /usr/libexec/obsidian /etc/obsidian
fi