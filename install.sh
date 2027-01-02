#!/usr/bin/env bash
set -euo pipefail

# DESTDIR-aware staged install for the unified obsidian binary.
# Supports both the source/build tree and the extracted obsidian-artifacts-fedora bundle layout.
# Usage: DESTDIR=/custom/path bash installer/install.sh
#        (runs live when called without DESTDIR — but CI uses DESTDIR= staging)
# Note: PREFIX applies to $PREFIX/bin/obsidian. System-level asset paths
#       (/usr/libexec/obsidian, /usr/lib/obsidian, /usr/lib/systemd/system,
#       /usr/lib/tmpfiles.d, /usr/lib/sysusers.d, /usr/share/...) intentionally
#       remain fixed under /usr to match systemd unit ExecStart and system conventions.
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
first_file() { # first_file <candidate...>
  for c in "$@"; do
    if [ -n "$c" ] && [ -f "$c" ]; then
      printf '%s' "$c"
      return 0
    fi
  done
  return 1
}
put()  { # put <src> <abs-dest> <mode>
  [ -f "$1" ] || { warn "optional file missing, skipped: $1"; return 0; }
  run install -Dm"$3" "$1" "$DESTDIR$2"
}

# --- locate the single obsidian binary --------------------------------------
BIN="${OBSIDIAN_BIN:-}"
for c in "$SCRIPT_DIR/bin/obsidian" "$ROOT/target/release/obsidian" "$ROOT/target/debug/obsidian" "$ROOT/dist/bin/obsidian" "$(command -v obsidian 2>/dev/null || true)"; do
  [ -n "$BIN" ] && break
  [ -n "$c" ] && [ -x "$c" ] && BIN="$c"
done
[ -n "$BIN" ] || { printf '[install] ERROR: obsidian binary not found (set OBSIDIAN_BIN)\n' >&2; exit 1; }

run install -Dm0755 "$BIN" "$DESTDIR$PREFIX/bin/obsidian"
log "installed $DESTDIR$PREFIX/bin/obsidian"

# --- mihomo-slim (pruned Mihomo) into /usr/libexec/obsidian/mihomo ----------
MIHOMO_SRC=""
for c in "${MIHOMO_BIN:-}" "$SCRIPT_DIR/bin/mihomo-slim" "$ROOT/dist/bin/mihomo-slim" "$ROOT/packaging/mihomo/mihomo" "$SCRIPT_DIR/mihomo-slim"; do
  [ -n "$c" ] && [ -f "$c" ] && MIHOMO_SRC="$c" && break
done
if [ -n "$MIHOMO_SRC" ]; then
  run install -Dm0755 "$MIHOMO_SRC" "$DESTDIR/usr/libexec/obsidian/mihomo"
  log "installed $DESTDIR/usr/libexec/obsidian/mihomo"
elif [ -f "$SCRIPT_DIR/bin/mihomo-slim.gz" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    printf '+ gzip -dc %s > %s\n' "$SCRIPT_DIR/bin/mihomo-slim.gz" "$DESTDIR/usr/libexec/obsidian/mihomo"
    printf '+ chmod 0755 %s\n' "$DESTDIR/usr/libexec/obsidian/mihomo"
  else
    run install -d "$DESTDIR/usr/libexec/obsidian"
    gzip -dc "$SCRIPT_DIR/bin/mihomo-slim.gz" > "$DESTDIR/usr/libexec/obsidian/mihomo"
    chmod 0755 "$DESTDIR/usr/libexec/obsidian/mihomo"
  fi
  log "installed $DESTDIR/usr/libexec/obsidian/mihomo (decompressed from mihomo-slim.gz)"
else
  warn "mihomo-slim binary not found; $DESTDIR/usr/libexec/obsidian/mihomo not installed"
fi

# --- BPF LSM tracker object -------------------------------------------------
BPF_SRC=""
for c in "${BPF_OBJECT:-}" "$SCRIPT_DIR/bpf/bpf_lsm_tracker.bpf.o" \
       "$ROOT/crates/obsidian-bpf/target/bpf/bpf_lsm_tracker.bpf.o" \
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
for c in "${SELINUX_PP:-}" "$SCRIPT_DIR/selinux/obsidian.pp" "$ROOT/packaging/selinux/obsidian.pp" "$ROOT/dist/selinux/obsidian.pp"; do
  [ -n "$c" ] && [ -f "$c" ] && SELINUX_PP="$c" && break
done
if [ -n "$SELINUX_PP" ]; then
  run install -Dm0644 "$SELINUX_PP" "$DESTDIR/usr/lib/obsidian/obsidian.pp"
  log "installed $DESTDIR/usr/lib/obsidian/obsidian.pp"
else
  warn "obsidian.pp not found; SELinux policy not installed"
fi

# --- systemd units (bundle layout first, then repo-relative) ----------------
UNIT_DST="/usr/lib/systemd/system"
if [ -d "$SCRIPT_DIR/systemd/units" ]; then
  UNIT_SRC="$SCRIPT_DIR/systemd/units"
else
  UNIT_SRC="$ROOT/packaging/systemd"
fi
put "$UNIT_SRC/obsidian.service"             "$UNIT_DST/obsidian.service"             0644
put "$UNIT_SRC/obsidian.socket"              "$UNIT_DST/obsidian.socket"              0644
put "$UNIT_SRC/mihomo-slim.service"          "$UNIT_DST/mihomo-slim.service"          0644
if [ -d "$SCRIPT_DIR/systemd/dropins" ]; then
  for f in "$SCRIPT_DIR/systemd/dropins"/*; do
    [ -f "$f" ] || continue
    put "$f" "$UNIT_DST/mihomo-slim.service.d/$(basename "$f")" 0644
  done
else
  for d in "$UNIT_SRC"/*.service.d; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
      [ -f "$f" ] || continue
      put "$f" "$UNIT_DST/$(basename "$d")/$(basename "$f")" 0644
    done
  done
fi

# --- config, data, optional assets (bundle first, then repo fallback) -------
NFT_SRC="$(first_file "$SCRIPT_DIR/nft/obsidian-default.nft" "$ROOT/installer/obsidian-default.nft" || true)"
TOML_SRC="$(first_file "$SCRIPT_DIR/config/obsidian.toml" "$ROOT/packaging/config/obsidian.toml.example" || true)"
NOTICE_SRC="$(first_file "$SCRIPT_DIR/NOTICE/mihomo-NOTICE" "$ROOT/packaging/mihomo/NOTICE" || true)"
TMPFILES_SRC="$(first_file "$SCRIPT_DIR/tmpfiles/obsidian.conf" "$ROOT/packaging/tmpfiles/obsidian.conf" || true)"
SYSUSERS_SRC="$(first_file "$SCRIPT_DIR/sysusers/obsidian.conf" "$ROOT/packaging/sysusers.d/obsidian.conf" || true)"
POLKIT_SRC="$(first_file "$SCRIPT_DIR/polkit/org.obsidian.firewall.policy" "$ROOT/packaging/polkit/org.obsidian.firewall.policy" || true)"

[ -n "$NFT_SRC" ]      && put "$NFT_SRC"      "/etc/obsidian/obsidian-default.nft"                    0644 || warn "optional file missing, skipped: obsidian-default.nft"
[ -n "$TOML_SRC" ]     && put "$TOML_SRC"     "/etc/obsidian/obsidian.toml"                           0640 || warn "optional file missing, skipped: obsidian.toml"
[ -n "$NOTICE_SRC" ]   && put "$NOTICE_SRC"   "/usr/share/obsidian/mihomo/NOTICE"                     0644 || warn "optional file missing, skipped: NOTICE"
[ -n "$TMPFILES_SRC" ] && put "$TMPFILES_SRC" "/usr/lib/tmpfiles.d/obsidian.conf"                     0644 || warn "optional file missing, skipped: tmpfiles/obsidian.conf"
[ -n "$SYSUSERS_SRC" ] && put "$SYSUSERS_SRC" "/usr/lib/sysusers.d/obsidian.conf"                     0644 || warn "optional file missing, skipped: sysusers/obsidian.conf"
[ -n "$POLKIT_SRC" ]   && put "$POLKIT_SRC"   "/usr/share/polkit-1/actions/org.obsidian.firewall.policy" 0644 || warn "optional file missing, skipped: org.obsidian.firewall.policy"

# --- only touch the live system when not staging ---------------------------
if [ -z "$DESTDIR" ] && [ "$ENABLE_SERVICES" = 1 ]; then
  # Non-fatal pre-flight checks (informational only; never fail-open)
  if ! command -v semodule >/dev/null 2>&1; then
    warn "semodule not found; SELinux policy /usr/lib/obsidian/obsidian.pp will need manual loading if SELinux is enforcing"
  fi
  if [ -r /sys/kernel/security/lsm ] && ! grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then
    warn "kernel /sys/kernel/security/lsm does not list 'bpf'; BPF LSM object may fail to load"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    warn "firewalld is active; review /etc/obsidian/obsidian-default.nft priority/allow rules before applying"
  fi
  if command -v systemd-sysusers >/dev/null 2>&1 && [ -f /usr/lib/sysusers.d/obsidian.conf ]; then
    run systemd-sysusers /usr/lib/sysusers.d/obsidian.conf || warn "systemd-sysusers failed"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    run systemctl daemon-reload || warn "systemctl daemon-reload failed"
    run systemctl enable --now obsidian.socket \
      || warn "systemctl enable failed (live systemd may be unavailable)"
  fi
else
  log "staged under DESTDIR='$DESTDIR' — no systemctl/daemon-reload performed"
fi
