#!/usr/bin/env bash
set -euo pipefail

# DESTDIR-aware staged install for the unified obsidian binary.
# Usage: DESTDIR=/custom/path bash installer/install.sh
#        (runs live when called without DESTDIR — but CI uses DESTDIR= staging)
DESTDIR="${DESTDIR:-}"
PREFIX="${PREFIX:-/usr}"
DRY_RUN="${DRY_RUN:-0}"
ENABLE_SERVICES="${ENABLE_SERVICES:-1}"

log()  { printf '[install] %s\n' "$*"; }
warn() { printf '[install] WARN: %s\n' "$*" >&2; }
run()  { if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi; }
put()  { # put <src> <abs-dest> <mode>
  [ -f "$1" ] || { warn "optional file missing, skipped: $1"; return 0; }
  run install -Dm"$3" "$1" "$DESTDIR$2"
}

# --- locate the single obsidian binary --------------------------------------
BIN="${OBSIDIAN_BIN:-}"
for c in "$PWD/target/release/obsidian" "$PWD/target/debug/obsidian" "$(command -v obsidian 2>/dev/null || true)"; do
  [ -n "$BIN" ] && break
  [ -n "$c" ] && [ -x "$c" ] && BIN="$c"
done
[ -n "$BIN" ] || { printf '[install] ERROR: obsidian binary not found (set OBSIDIAN_BIN)\n' >&2; exit 1; }

run install -Dm0755 "$BIN" "$PREFIX/bin/obsidian"
log "installed $PREFIX/bin/obsidian"

# --- legacy name compatibility (symlinks; skipped on request) --------------
if [ "${CREATE_COMPAT_SYMLINKS:-1}" = 1 ]; then
  for n in obsidiand obsidianctl obsidian-adapter; do
    run ln -sfn obsidian "$DESTDIR$PREFIX/bin/$n"
  done
fi
# NOTE: symlinks require argv[0] dispatch in the binary. If the binary only
# dispatches on subcommands, emit wrapper scripts instead:
#   ln -sfn obsidian ... and write exec "$PREFIX/bin/obsidian" <subcommand>

# --- systemd units (repo-relative, never "installer/"-prefixed) ------------
UNIT_SRC="$PWD/packaging/systemd"
UNIT_DST="/usr/lib/systemd/system"
put "$UNIT_SRC/obsidian.service"             "$UNIT_DST/obsidian.service"             0644
put "$UNIT_SRC/obsidian.socket"              "$UNIT_DST/obsidian.socket"              0644
put "$UNIT_SRC/mihomo-slim.service"          "$UNIT_DST/mihomo-slim.service"          0644
for d in "$UNIT_SRC"/*.service.d; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    [ -f "$f" ] || continue
    put "$f" "$UNIT_DST/$(basename "$d")/$(basename "$f")" 0644
  done
done

# --- config, data, optional assets -----------------------------------------
put "$PWD/installer/obsidian-default.nft"     "/etc/obsidian/obsidian-default.nft"     0644
put "$PWD/packaging/obsidian/obsidian.toml"   "/etc/obsidian/obsidian.toml"            0640
put "$PWD/packaging/mihomo/mihomo"            "/usr/libexec/obsidian/mihomo"           0755
put "$PWD/packaging/mihomo/NOTICE"            "/usr/share/obsidian/mihomo/NOTICE"      0644
put "$PWD/packaging/tmpfiles.d/obsidian.conf" "/usr/lib/tmpfiles.d/obsidian.conf"    0644
put "$PWD/packaging/polkit/org.obsidian.firewall.policy" \
    "/usr/share/polkit-1/actions/org.obsidian.firewall.policy" 0644

# --- only touch the live system when not staging ---------------------------
if [ -z "$DESTDIR" ] && [ "$ENABLE_SERVICES" = 1 ] && command -v systemctl >/dev/null 2>&1; then
  run systemctl daemon-reload
  run systemctl enable --now obsidian.socket obsidian.service
else
  log "staged under DESTDIR='${DESTDIR}' — no systemctl/daemon-reload performed"
fi