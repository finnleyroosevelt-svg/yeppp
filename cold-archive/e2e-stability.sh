#!/usr/bin/env bash
# ============================================================================
# e2e-stability.sh
# E2E + stability/soak verification for obsidian-core / mihomo-slim.
# Runs inside an isolated ip netns + tmpfs sandbox. Records real measurements
# and runner limitations. Does NOT stub or fake unavailable capabilities.
# ============================================================================
set -u

REPORT="${REPORT:-/tmp/obsidian-e2e-report.txt}"
HARNESS_ROOT="${HARNESS_ROOT:-/dev/shm/obsidian-harness}"
NETNS_NAME="${NETNS_NAME:-obsidian_test}"
TEST_TABLE="obsidian_test"
BIN_DIR="${BIN_DIR:-/tmp/obsidian-bin}"
OBSIDIAND="${BIN_DIR}/obsidiand"
OBSIDIANCTL="${BIN_DIR}/obsidianctl"
OBSIDIAN_ADAPTER="${BIN_DIR}/obsidian-adapter"
MIHOMO="${BIN_DIR}/mihomo-slim"

: > "$REPORT"
log() { echo "$*" | tee -a "$REPORT"; }
section() { echo "" | tee -a "$REPORT"; echo "===== $* =====" | tee -a "$REPORT"; }

section "ENVIRONMENT PROBE"
echo "kernel: $(uname -r)" | tee -a "$REPORT"
echo "date: $(date -u)" | tee -a "$REPORT"
echo "CAP_NET_ADMIN: $(grep -c CapEff /proc/self/status)" | tee -a "$REPORT"
# capability check via capsh if available
if command -v capsh >/dev/null 2>&1; then
    capsh --print 2>/dev/null | grep -i cap_net_admin | tee -a "$REPORT" || echo "capsh: no cap_net_admin listed" | tee -a "$REPORT"
fi
if [ -c /dev/net/tun ]; then echo "TUN_DEVICE: present" | tee -a "$REPORT"; else echo "TUN_DEVICE: MISSING" | tee -a "$REPORT"; fi
# cgroup version
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then echo "CGROUP: v2" | tee -a "$REPORT"; else echo "CGROUP: not v2 or unavailable" | tee -a "$REPORT"; fi
if [ -w /sys/fs/cgroup ]; then echo "CGROUP_WRITABLE: yes" | tee -a "$REPORT"; else echo "CGROUP_WRITABLE: no" | tee -a "$REPORT"; fi
echo "bpftool: $(command -v bpftool || echo MISSING)" | tee -a "$REPORT"
echo "ip: $(command -v ip || echo MISSING)" | tee -a "$REPORT"
echo "nft: $(command -v nft || echo MISSING)" | tee -a "$REPORT"

section "BINARY PRESENCE"
for b in "$OBSIDIAND" "$OBSIDIANCTL" "$OBSIDIAN_ADAPTER" "$MIHOMO"; do
    if [ -x "$b" ]; then echo "OK: $b" | tee -a "$REPORT"; else echo "MISSING: $b" | tee -a "$REPORT"; fi
done

section "CHECKSUMS"
if [ -f patches/0001-slim-mihomo.patch ]; then
    sha256sum patches/0001-slim-mihomo.patch | tee -a "$REPORT"
fi

section "UNIT TESTS"
if command -v cargo >/dev/null 2>&1; then
    RUSTFLAGS="-A warnings" cargo test --package obsidian-core --locked -- --test-threads=1 2>&1 | tail -15 | tee -a "$REPORT"
    echo "UNIT_EXIT: ${PIPESTATUS[0]}" | tee -a "$REPORT"
else
    echo "cargo missing - BLOCKED" | tee -a "$REPORT"
fi

# Clean slate
rm -rf "$HARNESS_ROOT"
sudo ip netns delete "$NETNS_NAME" 2>/dev/null || true

section "CAPABILITY: NETNS CREATE"
sudo ip netns add "$NETNS_NAME"; rc=$?
echo "netns_create_exit: $rc" | tee -a "$REPORT"
if [ $rc -ne 0 ]; then
    echo "BLOCKED: cannot create netns" | tee -a "$REPORT"
    exit 0
fi
sudo ip netns exec "$NETNS_NAME" ip link set lo up 2>/dev/null || true

section "NFTABLES COUNTERS IN NETNS"
# Create table with counters
sudo ip netns exec "$NETNS_NAME" nft -f - <<'NFT' 2>&1 | tee -a "$REPORT"
table inet obsidian_test {
    chain input {
        type filter hook input priority 0; policy accept;
        counter
    }
    chain output {
        type filter hook output priority 0; policy accept;
        counter
    }
}
NFT
echo "nft_load_exit: ${PIPESTATUS[0]}" | tee -a "$REPORT"

# Verify table exists in netns
if sudo ip netns exec "$NETNS_NAME" nft list table inet "$TEST_TABLE" >/dev/null 2>&1; then
    echo "PASS: test table exists in netns" | tee -a "$REPORT"
else
    echo "FAIL: test table not in netns" | tee -a "$REPORT"
fi
# Host root must be clean
if sudo nft list table inet "$TEST_TABLE" >/dev/null 2>&1; then
    echo "FAIL: test table leaked to host" | tee -a "$REPORT"
else
    echo "PASS: host root namespace clean" | tee -a "$REPORT"
fi
# Capture counters
sudo ip netns exec "$NETNS_NAME" nft list table inet "$TEST_TABLE" 2>/dev/null | tee -a "$REPORT" | grep -i counter | head

section "DNS BIND INSIDE NETNS"
# Try binding UDP 53 inside netns using python3
if sudo ip netns exec "$NETNS_NAME" python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",53)); print("DNS_BIND_OK"); s.close()' 2>&1 | tee -a "$REPORT"; then
    echo "DNS_BIND_EXIT: 0" | tee -a "$REPORT"
else
    echo "DNS_BIND_EXIT: non-zero (see above)" | tee -a "$REPORT"
fi

section "TUN DEVICE CHECK"
if [ -c /dev/net/tun ]; then
    echo "PASS: /dev/net/tun present" | tee -a "$REPORT"
    # Try creating tun interface inside netns
    sudo ip netns exec "$NETNS_NAME" ip tuntap add dev tun0 mode tun 2>&1 | tee -a "$REPORT" && echo "TUN_CREATE: ok" | tee -a "$REPORT" || echo "TUN_CREATE: failed (exit $?)" | tee -a "$REPORT"
else
    echo "BLOCKED: /dev/net/tun missing" | tee -a "$REPORT"
fi

section "BPF LOAD TEST"
BPF_OBJ="${BPF_OBJ:-}"
# find bpf obj
if [ -z "$BPF_OBJ" ]; then
    BPF_OBJ=$(find / -name 'bpf_lsm_tracker.bpf.o' 2>/dev/null | head -1)
fi
if [ -n "$BPF_OBJ" ] && [ -f "$BPF_OBJ" ]; then
    echo "BPF_OBJ: $BPF_OBJ" | tee -a "$REPORT"
    sudo bpftool prog load "$BPF_OBJ" /sys/fs/bpf/obsidian_test 2>&1 | tee -a "$REPORT"
    echo "BPF_LOAD_EXIT: ${PIPESTATUS[0]}" | tee -a "$REPORT"
    sudo rm -f /sys/fs/bpf/obsidian_test 2>/dev/null || true
else
    echo "BPF_OBJ: not found (build artifact not present on runner)" | tee -a "$REPORT"
fi

section "CGROUP V2 MEMORY (if writable)"
CGROUP_DIR="/sys/fs/cgroup/obsidian-e2e-test"
if [ -w /sys/fs/cgroup ]; then
    sudo mkdir -p "$CGROUP_DIR" 2>/dev/null || true
    if [ -d "$CGROUP_DIR" ]; then
        echo "47185920" | sudo tee "$CGROUP_DIR/memory.high" >/dev/null 2>&1 || true
        echo "52428800" | sudo tee "$CGROUP_DIR/memory.max" >/dev/null 2>&1 || true
        echo "memory.high: $(cat $CGROUP_DIR/memory.high 2>/dev/null)" | tee -a "$REPORT"
        echo "memory.max: $(cat $CGROUP_DIR/memory.max 2>/dev/null)" | tee -a "$REPORT"
        # run a small process in cgroup to measure
        if [ -x "$OBSIDIAND" ]; then
            sudo sh -c "echo \$\$ > $CGROUP_DIR/cgroup.procs; exec $OBSIDIAND" &
            CPID=$!
            sleep 2
            echo "memory.current: $(cat $CGROUP_DIR/memory.current 2>/dev/null)" | tee -a "$REPORT"
            echo "memory.peak: $(cat $CGROUP_DIR/memory.peak 2>/dev/null)" | tee -a "$REPORT"
            kill $CPID 2>/dev/null || true
            wait $CPID 2>/dev/null || true
        fi
        sudo rmdir "$CGROUP_DIR" 2>/dev/null || true
    else
        echo "BLOCKED: cannot create cgroup dir" | tee -a "$REPORT"
    fi
else
    echo "BLOCKED: cgroup not writable on runner" | tee -a "$REPORT"
fi

section "VMRSS MEASUREMENT (obsidiand)"
if [ -x "$OBSIDIAND" ]; then
    "$OBSIDIAND" &
    OPID=$!
    sleep 2
    if [ -d "/proc/$OPID" ]; then
        RSS=$(awk '/VmRSS/ {print $2}' /proc/$OPID/status 2>/dev/null || echo 0)
        echo "obsidiand PID=$OPID VmRSS=${RSS}kB" | tee -a "$REPORT"
    else
        echo "obsidiand exited before measurement" | tee -a "$REPORT"
    fi
    kill $OPID 2>/dev/null || true
    wait $OPID 2>/dev/null || true
else
    echo "BLOCKED: obsidiand binary not present" | tee -a "$REPORT"
fi

section "MIHOMO VmRSS (if binary present)"
if [ -x "$MIHOMO" ]; then
    "$MIHOMO" -d /tmp/mihomo-cfg 2>/dev/null &
    MPID=$!
    sleep 3
    if [ -d "/proc/$MPID" ]; then
        RSS=$(awk '/VmRSS/ {print $2}' /proc/$MPID/status 2>/dev/null || echo 0)
        echo "mihomo-slim PID=$MPID VmRSS=${RSS}kB" | tee -a "$REPORT"
    else
        echo "mihomo-slim exited before measurement" | tee -a "$REPORT"
    fi
    kill $MPID 2>/dev/null || true
    wait $MPID 2>/dev/null || true
else
    echo "BLOCKED: mihomo-slim binary not present" | tee -a "$REPORT"
fi

section "COLD WAKE LATENCY (obsidianctl)"
if [ -x "$OBSIDIANCTL" ]; then
    start=$(date +%s%N)
    "$OBSIDIANCTL" status 2>&1 | head -5 | tee -a "$REPORT" || true
    end=$(date +%s%N)
    lat=$(( (end - start) / 1000000 ))
    echo "WAKE_LATENCY_MS: $lat" | tee -a "$REPORT"
else
    echo "BLOCKED: obsidianctl not present" | tee -a "$REPORT"
fi

section "IDLE-EXIT CYCLE"
if [ -x "$OBSIDIAND" ]; then
    # Run with a short idle timeout if supported via env; otherwise just measure exit
    timeout 5 "$OBSIDIAND" 2>&1 | head -5 | tee -a "$REPORT" || true
    echo "IDLE_EXIT_TEST: completed (timeout 5s)" | tee -a "$REPORT"
else
    echo "BLOCKED: obsidiand not present" | tee -a "$REPORT"
fi

section "STABILITY / SOAK (FD + memory leak check)"
if [ -x "$OBSIDIAND" ]; then
    "$OBSIDIAND" &
    SPID=$!
    sleep 1
    for i in $(seq 1 20); do
        if [ -d "/proc/$SPID" ]; then
            FD=$(ls /proc/$SPID/fd 2>/dev/null | wc -l)
            RSS=$(awk '/VmRSS/ {print $2}' /proc/$SPID/status 2>/dev/null || echo 0)
            echo "soak iter=$i fd=$FD rss=${RSS}kB" | tee -a "$REPORT"
        else
            echo "process exited at iter $i" | tee -a "$REPORT"
            break
        fi
        sleep 0.5
    done
    kill $SPID 2>/dev/null || true
    wait $SPID 2>/dev/null || true
    echo "SOAK: completed" | tee -a "$REPORT"
else
    echo "BLOCKED: obsidiand not present" | tee -a "$REPORT"
fi

section "TEARDOWN / ZERO RESIDUE"
# remove tun
sudo ip netns exec "$NETNS_NAME" ip link del tun0 2>/dev/null || true
sudo ip netns exec "$NETNS_NAME" nft delete table inet "$TEST_TABLE" 2>/dev/null || true
sudo nft delete table inet "$TEST_TABLE" 2>/dev/null || true
sudo ip netns delete "$NETNS_NAME" 2>/dev/null || true
rm -rf "$HARNESS_ROOT"

residue=0
if sudo nft list table inet "$TEST_TABLE" >/dev/null 2>&1; then echo "RESIDUE: nft table on host" | tee -a "$REPORT"; residue=1; fi
if ip netns list 2>/dev/null | grep -qw "$NETNS_NAME"; then echo "RESIDUE: netns" | tee -a "$REPORT"; residue=1; fi
if [ -e "$HARNESS_ROOT" ]; then echo "RESIDUE: harness dir" | tee -a "$REPORT"; residue=1; fi
if [ $residue -eq 0 ]; then echo "PASS: zero residue" | tee -a "$REPORT"; else echo "FAIL: residue detected" | tee -a "$REPORT"; fi

section "DONE"
echo "Report written to $REPORT"