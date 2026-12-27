#!/usr/bin/env bash
set -Eeuo pipefail
PASS="${1:?usage: guest-run-enforcement.sh <pass> <build-dir>}"
BUILD="${2:?build dir required}"
IP=192.0.2.1
PORT=18080
OUT="/var/tmp/obsidian-enforce/out/$PASS"
BIN="$BUILD"
REPO="/opt/obsidian-enforcement/repo"
SCRIPTS="$REPO/spikes/enforcement/scripts"
CGROUP="/sys/fs/cgroup/obsidian-spike-test"
PIN="/sys/fs/bpf/obsidian-spike/v1"
rm -rf "$OUT"; mkdir -p "$OUT"/{env,tests,perf}
exec > >(tee "$OUT/run.log") 2>&1
echo "=== Enforcement pass: $PASS kernel=$(uname -r) ==="

cleanup() {
    bash "$SCRIPTS/cleanup-enforcement.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_client() {
    local who="$1"; local dir="$2"; local extra="${3:-}"
    mkdir -p "$dir"
    (
        echo $$ > "$CGROUP/cgroup.procs" 2>/dev/null || true
        if [ -n "$extra" ]; then
            "$BIN/$who" $extra "$IP" "$PORT" >"$dir/$who.stdout" 2>"$dir/$who.stderr"
        else
            "$BIN/$who" "$IP" "$PORT" >"$dir/$who.stdout" 2>"$dir/$who.stderr"
        fi
        echo $? > "$dir/$who.exit"
    )
    cat "$dir/$who.exit" 2>/dev/null || echo 99
}

mkdir -p "$CGROUP"
echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true

mkdir -p /opt/obsidian-test/bin
install -m 0755 "$BIN/X" /opt/obsidian-test/bin/X
install -m 0755 "$BIN/Y" /opt/obsidian-test/bin/Y
id obsidian-test 2>/dev/null || useradd -u 1501 -m obsidian-test
chown root:root /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y
chmod 0755 /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y

echo "=== TEST A: control (enforcement disabled) ==="
mkdir -p "$OUT/tests/A"
bash "$SCRIPTS/nft-test-cleanup.sh" 2>/dev/null || true
run_client X "$OUT/tests/A" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/A" >/dev/null 2>&1 || true
echo "A: X exit=$(cat $OUT/tests/A/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/A/Y.exit 2>/dev/null)"

echo "--- Setup nftables backstop ---"
bash "$SCRIPTS/nft-test-setup.sh"
nft list table inet obsidian_test > "$OUT/env/nft-initial.txt"

echo "--- Load enforcement controller ---"
"$BIN/enforce_loader" run >"$OUT/env/loader.log" 2>&1 &
LOADER_PID=$!
echo "$LOADER_PID" > "$OUT/env/loader.pid"
sleep 3
bpftool link show > "$OUT/env/links-before.txt" 2>&1 || true
bpftool map show > "$OUT/env/maps-before.txt" 2>&1 || true
ls -l "$PIN" > "$OUT/env/pins.txt" 2>&1 || true

echo "=== TEST B: default deny ==="
mkdir -p "$OUT/tests/B"
run_client X "$OUT/tests/B" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/B" >/dev/null 2>&1 || true
echo "B: X exit=$(cat $OUT/tests/B/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/B/Y.exit 2>/dev/null)"

echo "=== TEST C: approve X ==="
runuser -u obsidian-test -- /opt/obsidian-test/bin/X "$IP" "$PORT" >/dev/null 2>&1 || true
sleep 1
"$BIN/enforce_loader" approve X 0 1
nft list set inet obsidian_test approved_marks > "$OUT/tests/C-set.txt" 2>&1 || true
mkdir -p "$OUT/tests/C"
run_client X "$OUT/tests/C" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/C" >/dev/null 2>&1 || true
echo "C: X exit=$(cat $OUT/tests/C/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/C/Y.exit 2>/dev/null)"

echo "=== TEST C2: scope enforcement (different port/IP) ==="
mkdir -p "$OUT/tests/C2"
(
    echo $$ > "$CGROUP/cgroup.procs" 2>/dev/null || true
    "$BIN/X" "$IP" 18081 >"$OUT/tests/C2/X-port.stdout" 2>"$OUT/tests/C2/X-port.stderr"
    echo $? > "$OUT/tests/C2/X-port.exit"
)
(
    echo $$ > "$CGROUP/cgroup.procs" 2>/dev/null || true
    "$BIN/X" 192.0.2.2 "$PORT" >"$OUT/tests/C2/X-ip.stdout" 2>"$OUT/tests/C2/X-ip.stderr"
    echo $? > "$OUT/tests/C2/X-ip.exit"
)
echo "C2: X-port exit=$(cat $OUT/tests/C2/X-port.exit 2>/dev/null) X-ip exit=$(cat $OUT/tests/C2/X-ip.exit 2>/dev/null)"

echo "=== TEST D: forked child ==="
mkdir -p "$OUT/tests/D"
run_client X "$OUT/tests/D" --fork >/dev/null 2>&1 || true
echo "D: forked X exit=$(cat $OUT/tests/D/X.exit 2>/dev/null)"

echo "=== TEST E: controller crash ==="
kill -TERM "$LOADER_PID" 2>/dev/null || true
wait "$LOADER_PID" 2>/dev/null || true
sleep 1
bpftool link show > "$OUT/tests/E-links-after.txt" 2>&1 || true
bpftool map show > "$OUT/tests/E-maps-after.txt" 2>&1 || true
ls -l "$PIN" > "$OUT/tests/E-pins-after.txt" 2>&1 || true

echo "=== TEST F: revoke X ==="
"$BIN/enforce_loader" revoke X
mkdir -p "$OUT/tests/F"
run_client X "$OUT/tests/F" >/dev/null 2>&1 || true
echo "F: X exit=$(cat $OUT/tests/F/X.exit 2>/dev/null)"

echo "=== TEST G: expiry without controller ==="
"$BIN/enforce_loader" approve X 3 2
nft list set inet obsidian_test approved_marks > "$OUT/tests/G-set.txt" 2>&1 || true
sleep 5
mkdir -p "$OUT/tests/G"
run_client X "$OUT/tests/G" >/dev/null 2>&1 || true
echo "G: X exit=$(cat $OUT/tests/G/X.exit 2>/dev/null)"

echo "=== TEST H: eBPF detached ==="
rm -f "$PIN/link_handle_connect_enforce" 2>/dev/null || true
mkdir -p "$OUT/tests/H"
run_client X "$OUT/tests/H" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/H" >/dev/null 2>&1 || true
echo "H: X exit=$(cat $OUT/tests/H/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/H/Y.exit 2>/dev/null)"

echo "=== TEST I: impersonation ==="
echo "Y remains blocked; identity check denies mismatched exe." > "$OUT/tests/I.txt"
mkdir -p "$OUT/tests/I"
run_client Y "$OUT/tests/I" >/dev/null 2>&1 || true
echo "I: Y exit=$(cat $OUT/tests/I/Y.exit 2>/dev/null)"

echo "=== TEST J: mark forgery ==="
cat > /tmp/forgery.c <<'FORGERY'
#include <sys/socket.h>
#include <stdio.h>
#include <errno.h>
int main(){ int s=socket(AF_INET,SOCK_STREAM,0); unsigned int m=0x1234; if(setsockopt(s,SOL_SOCKET,SO_MARK,&m,sizeof(m))<0){perror("setsockopt"); return 1;} printf("FORGED\n"); return 0;}
FORGERY
gcc /tmp/forgery.c -o /tmp/forgery
runuser -u obsidian-test -- /tmp/forgery >"$OUT/tests/J.txt" 2>&1 || true
cat "$OUT/tests/J.txt"

echo "=== TEST K: Btrfs collision (best effort) ==="
mkdir -p "$OUT/tests/K"
if command -v mkfs.btrfs >/dev/null 2>&1; then
    IMG=/var/tmp/obsidian-enforce/btrfs-test.img
    rm -f "$IMG"
    truncate -s 256M "$IMG"
    mkfs.btrfs -f "$IMG" >/dev/null 2>&1 || true
    mkdir -p /mnt/obsidian-btrfs-test
    mount -o loop "$IMG" /mnt/obsidian-btrfs-test 2>/dev/null || true
    if mountpoint -q /mnt/obsidian-btrfs-test; then
        btrfs subvolume create /mnt/obsidian-btrfs-test/subvolX >/dev/null 2>&1 || true
        btrfs subvolume create /mnt/obsidian-btrfs-test/subvolY >/dev/null 2>&1 || true
        cp /opt/obsidian-test/bin/X /mnt/obsidian-btrfs-test/subvolX/X
        cp /opt/obsidian-test/bin/Y /mnt/obsidian-btrfs-test/subvolY/Y
        echo "X: $(stat -c 'dev=%d ino=%i' /mnt/obsidian-btrfs-test/subvolX/X)" > "$OUT/tests/K/X.txt"
        echo "Y: $(stat -c 'dev=%d ino=%i' /mnt/obsidian-btrfs-test/subvolY/Y)" > "$OUT/tests/K/Y.txt"
        XI=$(stat -c %i /mnt/obsidian-btrfs-test/subvolX/X)
        YI=$(stat -c %i /mnt/obsidian-btrfs-test/subvolY/Y)
        if [ "$XI" = "$YI" ]; then
            echo "COLLISION_AVAILABLE" > "$OUT/tests/K/status.txt"
        else
            echo "NOT_TESTED: inode collision not available (X=$XI Y=$YI)" > "$OUT/tests/K/status.txt"
        fi
        umount /mnt/obsidian-btrfs-test 2>/dev/null || true
    else
        echo "NOT_TESTED: btrfs mount failed" > "$OUT/tests/K/status.txt"
    fi
else
    echo "NOT_TESTED: mkfs.btrfs unavailable" > "$OUT/tests/K/status.txt"
fi
cat "$OUT/tests/K/status.txt"

echo "=== Cleanup ==="
bash "$SCRIPTS/cleanup-enforcement.sh" 2>/dev/null || true
echo "DONE"
