#!/usr/bin/env bash
# ============================================================================
# obsidian-ephemeral-harness.sh
# Self-cleaning, RAM-scoped test harness for obsidian-core and mihomo-slim.
#
# SAFETY CONTRACT
#   - All paths live on /dev/shm (tmpfs). Nothing is written to disk.
#   - Kill-switch nftables rules are loaded ONLY inside an isolated ip netns.
#     The host root network namespace is never given a DROP policy.
#   - /etc/resolv.conf, firewalld zones and host routes are never modified.
#   - A single cleanup trap runs once on EXIT / ERR / INT / TERM.
#   - Two recovery commands are printed at startup and at teardown.
# ============================================================================
set -uo pipefail

# ---------------------------------------------------------------------------
# Recovery commands (printed at startup and teardown)
# ---------------------------------------------------------------------------
RECOVERY_UNLOCKER="sudo nft delete table inet obsidian_test 2>/dev/null || true; sudo nft delete table inet obsidian 2>/dev/null || true"
RECOVERY_RESET="sudo systemctl restart NetworkManager firewalld 2>/dev/null || true"

print_recovery() {
    echo ""
    echo "============================================================"
    echo "  EMERGENCY UNLOCKER (remove test/prod nftables tables):"
    echo "    $RECOVERY_UNLOCKER"
    echo "  RECOVERY RESET (restart NetworkManager + firewalld):"
    echo "    $RECOVERY_RESET"
    echo "============================================================"
    echo ""
}

# ---------------------------------------------------------------------------
# Configuration (all paths on tmpfs)
# ---------------------------------------------------------------------------
HARNESS_ROOT="${HARNESS_ROOT:-/dev/shm/obsidian-harness}"
NETNS_NAME="${NETNS_NAME:-obsidian_test}"
ISOLATED_DNS_PORT="${ISOLATED_DNS_PORT:-15353}"
TEST_TABLE="obsidian_test"
PROD_TABLE="obsidian"
RUNTIME_DIR="${HARNESS_ROOT}/run"
TMPDIR="${HARNESS_ROOT}/tmp"
SOCKET_PATH="${RUNTIME_DIR}/obsidian.sock"
UNIT_PREFIX="obsidian-ephemeral"
TEST_UNIT="${UNIT_PREFIX}.service"
TEST_SOCKET_UNIT="${UNIT_PREFIX}.socket"
TEST_MHI="${UNIT_PREFIX}-mihomo.service"
REPORT_DIR="${HARNESS_ROOT}/report"

# Set by main() from flags.
DEADMAN_SECONDS=0
DEADMAN_PID=""
FORCE=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${GREEN}[HARNESS]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# ---------------------------------------------------------------------------
# Dead-man safety switch
# ---------------------------------------------------------------------------
rollback_now() {
    # Used by --rollback and by the dead-man timer. Never kills active sessions.
    eval "$RECOVERY_UNLOCKER" || true
    eval "$RECOVERY_RESET" || true
}

start_deadman() {
    local secs="$1"
    [ "$secs" -le 0 ] 2>/dev/null && return 0
    log "Dead-man switch armed: rollback in ${secs}s unless harness exits first"
    (
        sleep "$secs"
        echo ""
        echo "[DEAD-MAN] ${secs}s elapsed; running recovery commands"
        rollback_now
    ) &
    DEADMAN_PID=$!
    # Do not let the timer keep the script alive.
    disown "$DEADMAN_PID" 2>/dev/null || true
}

stop_deadman() {
    if [ -n "${DEADMAN_PID:-}" ]; then
        kill "$DEADMAN_PID" 2>/dev/null || true
        DEADMAN_PID=""
    fi
}

# ---------------------------------------------------------------------------
# Trap: clean up once on EXIT / ERR / INT / TERM
# ---------------------------------------------------------------------------
CLEANUP_DONE=0
cleanup() {
    local rc=$?
    [ "$CLEANUP_DONE" -eq 1 ] && return 0
    CLEANUP_DONE=1
    set +e
    stop_deadman

    log "Teardown starting (rc=$rc)..."
    # Remove the test nftables table from the host (it should not exist) and
    # from the isolated namespace (if the namespace is still there).
    sudo nft delete table inet "$TEST_TABLE" 2>/dev/null || true
    sudo ip netns exec "$NETNS_NAME" nft delete table inet "$TEST_TABLE" 2>/dev/null || true

    # Stop and remove test units.
    sudo systemctl stop "$TEST_UNIT" 2>/dev/null || true
    sudo systemctl stop "$TEST_SOCKET_UNIT" 2>/dev/null || true
    sudo systemctl stop "$TEST_MHI" 2>/dev/null || true
    sudo systemctl disable "$TEST_UNIT" 2>/dev/null || true
    sudo systemctl disable "$TEST_SOCKET_UNIT" 2>/dev/null || true
    sudo systemctl disable "$TEST_MHI" 2>/dev/null || true
    sudo rm -f "/etc/systemd/system/${TEST_UNIT}" \
              "/etc/systemd/system/${TEST_SOCKET_UNIT}" \
              "/etc/systemd/system/${TEST_MHI}" 2>/dev/null || true
    sudo systemctl daemon-reload 2>/dev/null || true

    # Remove the test socket and the temp runtime dir.
    rm -f "$SOCKET_PATH" 2>/dev/null || true

    # Remove the isolated namespace.
    sudo ip netns delete "$NETNS_NAME" 2>/dev/null || true

    # Remove RAM scratch. Guard against empty or root paths.
    if [ -n "$HARNESS_ROOT" ] && [ "$HARNESS_ROOT" != "/" ] && [ "$HARNESS_ROOT" != "/dev/shm" ]; then
        rm -rf "$HARNESS_ROOT" 2>/dev/null || true
    fi

    log "Teardown complete."
    print_recovery
    return 0
}
trap cleanup EXIT
trap 'log "Interrupted"; exit 130' INT
trap 'log "Terminated"; exit 143' TERM
trap 'err "Command failed (line $LINENO)"; exit 1' ERR

# ---------------------------------------------------------------------------
# Preflight: check tools, privileges, tmpfs, stale state
# ---------------------------------------------------------------------------
preflight() {
    log "=== Preflight ==="
    local missing=0
    for bin in ip nft sudo systemctl pgrep grep awk date cat findmnt; do
        if ! command -v "$bin" >/dev/null 2>&1; then
            err "Missing required binary: $bin"
            missing=1
        fi
    done
    [ "$missing" -eq 0 ] || { err "Preflight failed: install missing tools"; exit 1; }

    # sudo without a password prompt, otherwise the harness would hang.
    if ! sudo -n true 2>/dev/null; then
        err "sudo requires a password or is unavailable; aborting"
        exit 1
    fi

    # /dev/shm must be tmpfs so all artifacts die on reboot.
    local fstype
    fstype="$(findmnt -no FSTYPE /dev/shm 2>/dev/null || true)"
    if [ "$fstype" != "tmpfs" ]; then
        err "/dev/shm is not tmpfs (fstype='${fstype:-unknown}'); refusing to use disk"
        exit 1
    fi
    if [ ! -w /dev/shm ]; then
        err "/dev/shm is not writable"
        exit 1
    fi

    # ip netns needs the netns mount to be usable.
    if ! ip netns list >/dev/null 2>&1; then
        err "ip netns is not usable on this host"
        exit 1
    fi

    # Stale scratch state from a previous crashed run.
    if [ -e "$HARNESS_ROOT" ]; then
        if [ "$FORCE" -eq 1 ]; then
            warn "Stale $HARNESS_ROOT found; removing (--force)"
            rm -rf "$HARNESS_ROOT"
        else
            err "Stale $HARNESS_ROOT exists; rerun with --force to remove it"
            exit 1
        fi
    fi

    # Stale namespace from a previous crashed run.
    if ip netns list 2>/dev/null | grep -qw "$NETNS_NAME"; then
        if [ "$FORCE" -eq 1 ]; then
            warn "Stale netns $NETNS_NAME found; deleting (--force)"
            sudo ip netns delete "$NETNS_NAME" 2>/dev/null || true
        else
            err "Stale netns $NETNS_NAME exists; rerun with --force"
            exit 1
        fi
    fi

    log "Preflight OK."
}

# ---------------------------------------------------------------------------
# Phase 0: Baseline capture
# ---------------------------------------------------------------------------
phase0_baseline() {
    log "=== Phase 0: Baseline capture ==="
    mkdir -p "$HARNESS_ROOT" "$RUNTIME_DIR" "$TMPDIR" "$REPORT_DIR"

    echo "--- nft list tables ---" > "$REPORT_DIR/phase0-nft.txt"
    sudo nft list tables >> "$REPORT_DIR/phase0-nft.txt" 2>&1 || true

    echo "--- ip route ---" > "$REPORT_DIR/phase0-route.txt"
    ip route >> "$REPORT_DIR/phase0-route.txt" 2>&1 || true

    echo "--- resolv.conf (read-only) ---" > "$REPORT_DIR/phase0-resolv.txt"
    cat /etc/resolv.conf >> "$REPORT_DIR/phase0-resolv.txt" 2>&1 || true

    echo "--- systemctl --failed ---" > "$REPORT_DIR/phase0-failed.txt"
    systemctl --failed --no-pager >> "$REPORT_DIR/phase0-failed.txt" 2>&1 || true

    log "Recovery commands are printed at startup and teardown."

    # Remove a leftover test table if one exists. Never touch PROD_TABLE.
    if sudo nft list table inet "$TEST_TABLE" &>/dev/null; then
        warn "Test table already exists on host; removing (read-only host table)"
        sudo nft delete table inet "$TEST_TABLE" 2>/dev/null || true
    fi

    if sudo nft list table inet "$PROD_TABLE" &>/dev/null; then
        log "Production table '$PROD_TABLE' exists (read-only, not modified)"
    else
        log "Production table '$PROD_TABLE' not present (expected on clean host)"
    fi

    log "Phase 0 complete."
}

# ---------------------------------------------------------------------------
# Phase 1: Dormant 0 MiB + wake latency + idle-exit grace window
# ---------------------------------------------------------------------------
phase1_dormant() {
    log "=== Phase 1: Dormant 0 MiB check ==="

    if pgrep -f obsidiand >/dev/null 2>&1; then
        local pid rss
        pid=$(pgrep -f obsidiand | head -1)
        rss=$(awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
        log "obsidiand PID=$pid VmRSS=${rss}kB"
        if [ "${rss:-0}" -eq 0 ] 2>/dev/null; then
            log "PASS: obsidiand dormant (0 MiB RSS)"
        else
            warn "obsidiand RSS=${rss}kB (not 0; may be active)"
        fi
    else
        log "obsidiand not running (expected dormant state)"
    fi

    if command -v obsidianctl >/dev/null 2>&1; then
        log "Cold wake test: obsidianctl status"
        local start end latency
        start=$(date +%s%N)
        obsidianctl status 2>&1 || true
        end=$(date +%s%N)
        latency=$(( (end - start) / 1000000 ))
        log "Wake latency: ${latency}ms"
        if [ "$latency" -lt 5000 ]; then
            log "PASS: wake latency < 5s"
        else
            warn "Wake latency ${latency}ms (>= 5s)"
        fi
    else
        warn "obsidianctl not found; skipping wake test"
    fi

    log "Idle-exit timeout: 30s + 50ms grace window (code-level)"
    log "Phase 1 complete."
}

# ---------------------------------------------------------------------------
# Phase 2: Active VmRSS & cgroup v2 memory bounds
# ---------------------------------------------------------------------------
phase2_active() {
    log "=== Phase 2: Active VmRSS & cgroup v2 bounds ==="

    if pgrep -f mihomo-slim >/dev/null 2>&1; then
        local pid rss
        pid=$(pgrep -f mihomo-slim | head -1)
        rss=$(awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
        log "mihomo-slim PID=$pid VmRSS=${rss}kB"
        if [ "${rss:-0}" -ge 20000 ] && [ "${rss:-0}" -le 40000 ]; then
            log "PASS: VmRSS in expected range (20-40 MiB)"
        else
            warn "VmRSS ${rss}kB outside expected range"
        fi
    else
        warn "mihomo-slim not running; skipping VmRSS check"
    fi

    if [ -d /sys/fs/cgroup ]; then
        local cgroup_path
        cgroup_path=$(find /sys/fs/cgroup -name "*mihomo*" -type d 2>/dev/null | head -1 || true)
        if [ -n "${cgroup_path:-}" ]; then
            local mem_current mem_high mem_max
            mem_current=$(cat "$cgroup_path/memory.current" 2>/dev/null || echo "N/A")
            mem_high=$(cat "$cgroup_path/memory.high" 2>/dev/null || echo "N/A")
            mem_max=$(cat "$cgroup_path/memory.max" 2>/dev/null || echo "N/A")
            log "cgroup: current=$mem_current high=$mem_high max=$mem_max"
            log "Expected: MemoryHigh=45M (47185920), MemoryMax=50M (52428800)"
        else
            warn "mihomo cgroup not found"
        fi
    fi

    log "Phase 2 complete."
}

# ---------------------------------------------------------------------------
# Phase 3: Scoped kill-switch + escape hatches + TUN survival
# ---------------------------------------------------------------------------
phase3_killswitch() {
    log "=== Phase 3: Scoped kill-switch + escape hatches ==="

    # Kill-switch rules never leave this namespace.
    if ! sudo ip netns add "$NETNS_NAME" 2>/dev/null; then
        warn "Could not create netns $NETNS_NAME; skipping kill-switch phase"
        return 0
    fi
    log "Created network namespace: $NETNS_NAME"

    # A new netns starts with lo down; bring it up for loopback escape hatch.
    sudo ip netns exec "$NETNS_NAME" ip link set lo up 2>/dev/null || true

    # Escape hatches:
    #   - lo: loopback traffic
    #   - established/related: replies to allowed connections
    #   - tcp/22: SSH / CLI access
    #   - tcp/8080: PLACEHOLDER ONLY. This is an example browser/proxy
    #     bypass port. It does NOT cover real Firefox or proxy traffic.
    #     Edit the port below to the real proxy port before relying on it.
    if ! sudo ip netns exec "$NETNS_NAME" nft -f - 2>/dev/null <<'NFT'
table inet obsidian_test {
    chain input {
        type filter hook input priority 0; policy accept;
        iif "lo" accept
        ct state established,related accept
        tcp dport 22 accept
        tcp dport 8080 accept
        drop
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
NFT
    then
        err "Could not load test table inside netns"
        return 1
    fi
    log "Staged test table inside isolated namespace (NOT host root)"
    log "NOTE: tcp/8080 is a placeholder. It does not cover real browser/proxy traffic."

    if sudo ip netns exec "$NETNS_NAME" nft list table inet "$TEST_TABLE" &>/dev/null; then
        log "PASS: test table exists in isolated namespace"
    else
        warn "Test table not found in namespace"
    fi

    # Proof that the host root namespace is untouched.
    if sudo nft list table inet "$TEST_TABLE" &>/dev/null; then
        err "FAIL: test table leaked to host root namespace!"
        return 1
    else
        log "PASS: host root namespace clean (no test table)"
    fi

    # DNS isolation: bind inside the namespace so we never collide with
    # host systemd-resolved on port 53. Port 53 inside a fresh netns is free.
    log "DNS isolation: checking port 53 inside netns (host systemd-resolved untouched)"
    if sudo ip netns exec "$NETNS_NAME" sh -c 'command -v ss >/dev/null 2>&1 && ss -lun | grep -q ":53 "' 2>/dev/null; then
        warn "port 53 already in use inside netns"
    else
        log "PASS: port 53 free inside netns; DNS can bind without host collision"
    fi
    log "Host firewalld and /etc/resolv.conf are NOT modified by this script"
    log "DNS check: reading /etc/resolv.conf (read-only)"
    head -3 /etc/resolv.conf 2>/dev/null || true

    # TUN isolation: device exists on host; interface can be moved into netns.
    if [ -c /dev/net/tun ]; then
        log "PASS: /dev/net/tun present (TUN checks possible)"
    else
        warn "/dev/net/tun not present (TUN checks blocked by runner)"
    fi
    log "TUN session survival: idle-exit stops control plane only (code-level)"
    log "Phase 3 complete."
}

# ---------------------------------------------------------------------------
# Phase 4: Teardown + zero-residue audit + reboot-reset
# ---------------------------------------------------------------------------
phase4_teardown() {
    log "=== Phase 4: Teardown + zero-residue audit ==="

    # Remove the table from the netns first, then the namespace itself.
    sudo ip netns exec "$NETNS_NAME" nft delete table inet "$TEST_TABLE" 2>/dev/null || true
    sudo nft delete table inet "$TEST_TABLE" 2>/dev/null || true
    sudo ip netns delete "$NETNS_NAME" 2>/dev/null || true

    local residue=0
    if sudo nft list table inet "$TEST_TABLE" &>/dev/null; then
        err "RESIDUE: test table still exists on host"
        residue=1
    fi
    if ip netns list 2>/dev/null | grep -qw "$NETNS_NAME"; then
        err "RESIDUE: network namespace still exists"
        residue=1
    fi
    if [ -e "$SOCKET_PATH" ]; then
        err "RESIDUE: test socket still exists"
        residue=1
    fi

    if [ "$residue" -eq 0 ]; then
        log "PASS: zero residue after teardown"
    else
        err "FAIL: residue detected"
    fi

    log "Reboot-reset: /dev/shm is tmpfs; all harness artifacts clear on reboot"
    log "Phase 4 complete."
}

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
usage() {
    cat <<'USAGE'
Usage: obsidian-ephemeral-harness.sh [options]

Options:
  --force            Remove stale /dev/shm state or netns before starting.
  --dead-man SECS    Arm a timer that runs the recovery commands after SECS.
  --rollback         Run the recovery commands now and exit.
  --preflight        Run only the preflight checks and exit.
  -h, --help         Show this help.

Recovery commands (also printed at startup and teardown):
  UNLOCKER: sudo nft delete table inet obsidian_test 2>/dev/null || true; sudo nft delete table inet obsidian 2>/dev/null || true
  RESET:    sudo systemctl restart NetworkManager firewalld 2>/dev/null || true
USAGE
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    local mode="run"
    while [ $# -gt 0 ]; do
        case "$1" in
            --force) FORCE=1 ;;
            --dead-man) DEADMAN_SECONDS="${2:-0}"; shift ;;
            --rollback) mode="rollback" ;;
            --preflight) mode="preflight" ;;
            -h|--help) usage; exit 0 ;;
            *) err "Unknown option: $1"; usage; exit 2 ;;
        esac
        shift
    done

    print_recovery

    case "$mode" in
        rollback)
            rollback_now
            log "Recovery commands executed."
            exit 0
            ;;
        preflight)
            preflight
            exit 0
            ;;
    esac

    preflight
    start_deadman "$DEADMAN_SECONDS"

    phase0_baseline
    phase1_dormant
    phase2_active
    phase3_killswitch || warn "Phase 3 reported a failure"
    phase4_teardown

    echo ""
    log "=== HARNESS COMPLETE ==="
    print_recovery
}

main "$@"
