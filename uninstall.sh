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

# --- stop and disable services BEFORE deleting unit files ------------------
if [ -z "$DESTDIR" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now obsidian.socket mihomo-slim.service 2>/dev/null \
    || warn "systemctl disable --now failed (live systemd may be unavailable)"
  # Defensive legacy cleanup: remove any leftover obsidiand units without
  # reintroducing a competing root daemon (disable only, never enable/start).
  systemctl disable --now obsidiand.service obsidiand.socket 2>/dev/null || true
fi

# --- single obsidian binary ------------------------------------------------
rmf "$PREFIX/bin/obsidian"
# --- legacy obsidiand cleanup (defensive file removal, no competing daemon) ---
rmf "$PREFIX/bin/obsidiand"
rmf "/usr/lib/systemd/system/obsidiand.service"
rmf "/usr/lib/systemd/system/obsidiand.socket"
rmf "/usr/lib/obsidian/bpf_lsm_tracker.bpf.o"
rmf "/usr/lib/obsidian/obsidian.pp"
rmdir "$DESTDIR/usr/lib/obsidian" 2>/dev/null || true

# only remove legacy symlinks if they point at obsidian
p="$DESTDIR$PREFIX/bin/obsidianctl"
[ -L "$p" ] && [ "$(readlink "$p")" = "obsidian" ] && rm -f "$p"

# --- mihomo-slim and shared assets -----------------------------------------
rmf "/usr/libexec/obsidian/mihomo"
rmf "/usr/share/polkit-1/actions/org.obsidian.firewall.policy"
rmf "/usr/lib/tmpfiles.d/obsidian.conf"
rmf "/usr/lib/sysusers.d/obsidian.conf"
rmf "/usr/share/obsidian/mihomo/NOTICE"

# --- systemd units ---------------------------------------------------------
for u in obsidian.service obsidian.socket mihomo-slim.service; do
  rmf "/usr/lib/systemd/system/$u"
done
rm -rf "$DESTDIR/usr/lib/systemd/system/mihomo-slim.service.d" \
       "$DESTDIR/usr/lib/systemd/system/obsidian.service.d" 2>/dev/null || true
rmf "/etc/obsidian/obsidian-default.nft"
rmf "/etc/obsidian/obsidian.toml"

# --- only touch the live system when not staging ---------------------------
if [ -z "$DESTDIR" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
  if command -v nft >/dev/null 2>&1 && nft list table inet obsidian >/dev/null 2>&1; then
    nft delete table inet obsidian || warn "failed to delete nft table inet obsidian"
  fi
  # Optional guarded SELinux module removal (only when explicitly requested)
  if [ "${REMOVE_SELINUX_POLICY:-0}" = 1 ] && command -v semodule >/dev/null 2>&1; then
    if semodule -l 2>/dev/null | awk '{print $1}' | grep -qx obsidian; then
      semodule -r obsidian || warn "failed to remove SELinux module 'obsidian'"
    fi
  fi
  # Note: the 'obsidian' system user (created by systemd-sysusers) is
  # intentionally preserved on uninstall to avoid orphaning owned files.
  if [ "$PURGE_DATA" = 1 ]; then
    rm -rf /run/obsidian /var/lib/obsidian
  else
    # Remove the runtime/state directories only when empty; keep user data.
    rmdir /run/obsidian /var/lib/obsidian 2>/dev/null || true
  fi
  rm -rf /usr/libexec/obsidian /etc/obsidian /usr/share/obsidian
else
  rmdir "$DESTDIR/usr/libexec/obsidian" 2>/dev/null || true
  rmdir "$DESTDIR/etc/obsidian" 2>/dev/null || true
  rmdir "$DESTDIR/usr/share/obsidian/mihomo" 2>/dev/null || true
  rmdir "$DESTDIR/usr/share/obsidian" 2>/dev/null || true
fi
log "uninstall complete"
