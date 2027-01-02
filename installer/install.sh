#!/usr/bin/env bash
set -euo pipefail

# DESTDIR-aware staged install for the unified obsidian binary.
# Usage: DESTDIR=/custom/path bash installer/install.sh
#        (runs live when called without DESTDIR — but CI uses DESTDIR= staging)
DESTDIR="${DESTDIR:-}"
PREFIX="${PREFIX:-/usr}"
DRY_RUN="${DRY_RUN:-0}"
ENABLE_SERVICES="${ENABLE_SERVICES:-1}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$PWD"
if [ ! -d "$ROOT/packaging" ] && [ -d "$SCRIPT_DIR/../packaging" ]; then
  ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
fi

log()  { printf '[install] %s\n' "$*"; }
warn() { printf '[install] WARN: %s\n' "$*" >&2; }
run()  { if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi; }
put()  { # put <src> <abs-dest> <mode>
  [ -f "$1" ] || { warn "optional file missing, skipped: $1"; return 0; }
  run install -Dm"$3" "$1" "$DESTDIR$2"
}

# --- locate the single obsidian binary --------------------------------------
BIN="${OBSIDIAN_BIN:-}"
for c in "$ROOT/target/release/obsidian" "$ROOT/target/debug/obsidian" "$ROOT/dist/bin/obsidian" "$(command -v obsidian 2>/dev/null || true)"; do
  [ -n "$BIN" ] && break
  [ -n "$c" ] && [ -x "$c" ] && BIN="$c"
done
[ -n "$BIN" ] || { printf '[install] ERROR: obsidian binary not found (set OBSIDIAN_BIN)\n' >&2; exit 1; }

run install -Dm0755 "$BIN" "$DESTDIR$PREFIX/bin/obsidian"
log "installed $DESTDIR$PREFIX/bin/obsidian"

# --- mihomo-slim (pruned Mihomo) into /usr/libexec/obsidian/mihomo ----------
MIHOMO_SRC=""
for c in "${MIHOMO_BIN:-}" "$ROOT/dist/bin/mihomo-slim" "$ROOT/packaging/mihomo/mihomo" "$SCRIPT_DIR/mihomo-slim"; do
  [ -n "$c" ] && [ -f "$c" ] && MIHOMO_SRC="$c" && break
done
if [ -n "$MIHOMO_SRC" ]; then
  run install -Dm0755 "$MIHOMO_SRC" "$DESTDIR/usr/libexec/obsidian/mihomo"
  log "installed $DESTDIR/usr/libexec/obsidian/mihomo"
else
  warn "mihomo-slim binary not found; $DESTDIR/usr/libexec/obsidian/mihomo not installed"
fi

# --- BPF LSM tracker object -------------------------------------------------
BPF_SRC=""
for c in "${BPF_OBJECT:-}" "$ROOT/crates/obsidian-bpf/target/bpf/bpf_lsm_tracker.bpf.o" \
       "$ROOT/dist/bpf/bpf_lsm_tracker.bpf.o" "$ROOT/bpf_lsm_tracker.bpf.o"; do
  [ -n "$c" ] && [ -f "$c" ] && BPF_SRC="$c" && break
done
if [ -n "$BPF_SRC" ]; then
  run install -Dm0644 "$BPF_SRC" "$DESTDIR/usr/lib/obsidian/bpf_lsm_tracker.bpf.o"
  log "installed $DESTDIR/usr/lib/obsidian/bpf_lsm_tracker.bpf.o"
else
  warn "bpf_lsm_tracker.bpf.o not found; $DESTDIR/usr/lib/obsidian/bpf_lsm_tracker.bpf.o not installed"
fi

# --- SELinux policy (optional) ----------------------------------------------
SELINUX_PP=""
for c in "${SELINUX_PP:-}" "$ROOT/packaging/selinux/obsidian.pp" "$ROOT/dist/selinux/obsidian.pp"; do
  [ -n "$c" ] && [ -f "$c" ] && SELINUX_PP="$c" && break
done
if [ -n "$SELINUX_PP" ]; then
  run install -Dm0644 "$SELINUX_PP" "$DESTDIR/usr/lib/obsidian/obsidian.pp"
  log "installed $DESTDIR/usr/lib/obsidian/obsidian.pp"
else
  warn "obsidian.pp not found; SELinux policy not installed"
fi

# --- systemd units (repo-relative, never "installer/"-prefixed) ------------
UNIT_SRC="$ROOT/packaging/systemd"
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
put "$ROOT/installer/obsidian-default.nft"            "/etc/obsidian/obsidian-default.nft"  0644
put "$ROOT/packaging/config/obsidian.toml.example"    "/etc/obsidian/obsidian.toml"         0640
put "$ROOT/packaging/mihomo/NOTICE"                   "/usr/share/obsidian/mihomo/NOTICE"   0644
put "$ROOT/packaging/tmpfiles/obsidian.conf"          "/usr/lib/tmpfiles.d/obsidian.conf"   0644
put "$ROOT/packaging/sysusers.d/obsidian.conf"        "/usr/lib/sysusers.d/obsidian.conf"   0644
put "$ROOT/packaging/polkit/org.obsidian.firewall.policy" \
    "/usr/share/polkit-1/actions/org.obsidian.firewall.policy" 0644

# --- only touch the live system when not staging ---------------------------
if [ -z "$DESTDIR" ] && [ "$ENABLE_SERVICES" = 1 ]; then
  if command -v systemd-sysusers >/dev/null 2>&1 && [ -f /usr/lib/sysusers.d/obsidian.conf ]; then
    run systemd-sysusers /usr/lib/sysusers.d/obsidian.conf || warn "systemd-sysusers failed"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    run systemctl daemon-reload || warn "systemctl daemon-reload failed"
    run systemctl enable --now obsidian.socket obsidian.service \
      || warn "systemctl enable failed (live systemd may be unavailable)"
  fi
else
  log "staged under DESTDIR='$DESTDIR' — no systemctl/daemon-reload performed"
fi
