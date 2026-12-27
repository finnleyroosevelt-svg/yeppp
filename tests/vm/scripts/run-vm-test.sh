#!/usr/bin/env bash
# Boot one real Fedora cloud guest in QEMU and run the network controls.
#
# Arguments:
#   1  Fedora release (44 or 45)
#   2  QEMU acceleration mode from committed config (kvm or tcg)
#   3  image lock JSON path
#   4  work directory (disposable, under RUNNER_TEMP)
#   5  artifact directory for this Fedora release
#
# Evidence written to the artifact directory:
#   env/, controls/A, controls/B, controls/C, result.json, summary.txt, test-run.log
set -Eeuo pipefail

FEDORA="${1:?usage: run-vm-test.sh <44|45> <kvm|tcg> <lock.json> <workdir> <artifact-dir>}"
ACCEL="${2:?acceleration required}"
LOCK="${3:?lock file required}"
WORK_ROOT="${4:?work dir required}"
ART="${5:?artifact dir required}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPTS="$ROOT/tests/vm/scripts"
source "$SCRIPTS/assertions.sh"

mkdir -p "$ART/controls" "$ART/env" "$WORK_ROOT"
ART="$(cd "$ART" && pwd)"
WORK_ROOT="$(cd "$WORK_ROOT" && pwd)"
exec > >(tee "$ART/test-run.log") 2>&1

case "$ACCEL" in
    kvm) ACCEL_LABEL="KVM (hardware virtualization)" ;;
    tcg) ACCEL_LABEL="TCG (software emulation; real Fedora guest kernel)" ;;
    *)
        echo "FATAL: unsupported QEMU_ACCEL='$ACCEL' (allowed: kvm, tcg)"
        exit 64
        ;;
esac

eval "$(python3 - "$LOCK" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
for k in ["fedora_release", "architecture", "image_name", "image_url",
          "sha256", "key_file", "signing_key_fingerprint"]:
    print(f"{k.upper()}={shlex.quote(str(d[k]))}")
PY
)"

echo "=== Obsidian Fedora VM test run ==="
echo "FEDORA_RELEASE=$FEDORA"
echo "ACCELERATION=$ACCEL"
echo "ACCELERATION_LABEL=$ACCEL_LABEL"
echo "RUN_ID=${GITHUB_RUN_ID:-local}"
echo "RUN_URL=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-augmented-meringue/Linux}/actions/runs/${GITHUB_RUN_ID:-0}"
echo "COMMIT=${GITHUB_SHA:-unknown}"
echo "IMAGE_URL=$IMAGE_URL"
echo "IMAGE_SHA256=$SHA256"

NETNS=obs-peer
TAP=tap-obs0
GUEST_IP=192.0.2.10
PEER_IP=192.0.2.1
TEST_PORT=18080
SSH_PORT=2222
TEST_IFACE_MAC=52:54:00:12:34:10
GUEST_MGMT_MAC=52:54:00:aa:bb:01

IMAGE_PATH="$WORK_ROOT/image/$IMAGE_NAME"
BIN_DIR="$WORK_ROOT/bin"
OVERLAY="$WORK_ROOT/overlay.qcow2"
SEED="$WORK_ROOT/seed.img"
SSH_KEY="$WORK_ROOT/id_ed25519"
QEMU_PIDFILE="$WORK_ROOT/qemu.pid"
SERVER_PIDFILE="$WORK_ROOT/peer-server.pid"
CAPTURE_PID=""
SERVER_BG_PID=""
CURRENT_CONTROL=""

guest_ssh() {
    ssh -i "$SSH_KEY" -p "$SSH_PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=5 -o ConnectionAttempts=1 \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
        fedora@127.0.0.1 "$@"
}

diag_value() {
    local v
    v="$(grep -m1 "^$1=" "$ART/env/guest-diagnostics.txt" 2>/dev/null || true)"
    printf '%s' "${v#*=}"
}

stop_capture() {
    if sudo pgrep -x tcpdump >/dev/null 2>&1; then
        sudo pkill -INT -x tcpdump 2>/dev/null || true
        for _ in $(seq 1 20); do
            sudo pgrep -x tcpdump >/dev/null 2>&1 || break
            sleep 0.25
        done
        sudo pkill -TERM -x tcpdump 2>/dev/null || true
    fi
    if [ -n "$CAPTURE_PID" ]; then
        wait "$CAPTURE_PID" 2>/dev/null || true
        CAPTURE_PID=""
    fi
}

stop_server() {
    if [ -f "$SERVER_PIDFILE" ]; then
        local spid
        spid="$(cat "$SERVER_PIDFILE" 2>/dev/null || true)"
        if [ -n "$spid" ] && sudo kill -0 "$spid" 2>/dev/null; then
            sudo kill -TERM "$spid" 2>/dev/null || true
            for _ in $(seq 1 20); do
                sudo kill -0 "$spid" 2>/dev/null || break
                sleep 0.25
            done
            sudo kill -KILL "$spid" 2>/dev/null || true
        fi
        rm -f "$SERVER_PIDFILE"
    fi
    if [ -n "$SERVER_BG_PID" ]; then
        wait "$SERVER_BG_PID" 2>/dev/null || true
        SERVER_BG_PID=""
    fi
}

cleanup() {
    set +e
    stop_capture
    stop_server
    if [ -f "$QEMU_PIDFILE" ]; then
        local qpid
        qpid="$(cat "$QEMU_PIDFILE" 2>/dev/null || true)"
        if [ -n "$qpid" ] && kill -0 "$qpid" 2>/dev/null; then
            kill -TERM "$qpid" 2>/dev/null
            for _ in $(seq 1 30); do
                kill -0 "$qpid" 2>/dev/null || break
                sleep 0.5
            done
            kill -KILL "$qpid" 2>/dev/null
        fi
        rm -f "$QEMU_PIDFILE"
    fi
    sudo ip netns del "$NETNS" 2>/dev/null
    sudo ip link del "$TAP" 2>/dev/null
    sudo ip link del obsbr0 2>/dev/null
    sudo ip link del veth-obs-host 2>/dev/null
    sudo pkill -TERM -x tcpdump 2>/dev/null
    set -e
}

write_result() {
    local verdict="$1"
    ART="$ART" FEDORA="$FEDORA" ACCEL="$ACCEL" CURRENT_CONTROL="$CURRENT_CONTROL" \
        VERDICT="$verdict" python3 - <<'PY'
import json, os
art = os.environ["ART"]
fedora = os.environ["FEDORA"]
accel = os.environ["ACCEL"]
current = os.environ.get("CURRENT_CONTROL", "")
verdict = os.environ["VERDICT"]
controls = {}
for c in ("A", "B", "C"):
    p = os.path.join(art, "controls", c, "control-result.txt")
    if os.path.exists(p):
        with open(p) as f:
            controls[c] = f.read().strip()
run_id = os.environ.get("GITHUB_RUN_ID", "local")
server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
repo = os.environ.get("GITHUB_REPOSITORY", "augmented-meringue/Linux")
label = ("KVM (hardware virtualization)" if accel == "kvm"
         else "TCG (software emulation; real Fedora guest kernel)")
result = {
    "fedora_release": fedora,
    "architecture": "x86_64",
    "acceleration": accel,
    "acceleration_label": label,
    "verdict": verdict,
    "failed_control": current if verdict != "pass" else "",
    "run_id": run_id,
    "run_url": f"{server}/{repo}/actions/runs/{run_id}",
    "commit": os.environ.get("GITHUB_SHA", "unknown"),
    "controls": controls,
}
with open(os.path.join(art, "result.json"), "w") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
lines = [
    f"Fedora release: {fedora} ({result['architecture']})",
    f"Acceleration: {accel} - {label}",
    f"Verdict: {verdict.upper()}",
    f"Run: {result['run_url']}",
    f"Commit: {result['commit']}",
    "Controls: " + ", ".join(f"{k}={v}" for k, v in controls.items()) +
    (f" (failed at control {current})" if current and verdict != "pass" else ""),
]
with open(os.path.join(art, "summary.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
}

finalize() {
    local rc=$?
    trap - EXIT
    set +e
    cleanup
    local verdict="pass"
    if [ "$rc" -ne 0 ]; then
        verdict="fail"
    fi
    write_result "$verdict"
    echo "=== VM TEST RESULT: fedora=$FEDORA accel=$ACCEL verdict=$verdict rc=$rc ==="
    exit "$rc"
}
trap finalize EXIT

# ---------------------------------------------------------------------------
# 1. Check the pinned, verified image is present.
# ---------------------------------------------------------------------------
echo "--- Check pinned image before boot ---"
if [ ! -f "$IMAGE_PATH" ]; then
    echo "FATAL: verified image is missing at $IMAGE_PATH"
    exit 70
fi
if [ ! -f "$ART/env/image-verification.txt" ]; then
    echo "FATAL: image verification evidence is missing in $ART/env"
    exit 70
fi
actual_image_sha="$(sha256sum "$IMAGE_PATH" | awk '{ print $1 }')"
assert_eq "$actual_image_sha" "$SHA256" "Image SHA-256 before boot"

# ---------------------------------------------------------------------------
# 2. Create isolated host test network (bridge + TAP + peer namespace).
# ---------------------------------------------------------------------------
echo "--- Set up isolated test network ---"
"$SCRIPTS/setup-network.sh" | tee "$ART/env/network-setup.txt"

# ---------------------------------------------------------------------------
# 3. Prepare overlay disk, SSH key and cloud-init NoCloud seed.
# ---------------------------------------------------------------------------
echo "--- Prepare overlay disk and cloud-init seed ---"
rm -f "$OVERLAY" "$SEED" "$SSH_KEY" "$SSH_KEY.pub"
qemu-img create -f qcow2 -F qcow2 -b "$IMAGE_PATH" "$OVERLAY" |
    tee "$ART/env/overlay-create.txt"
ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" \
    -C "obsidian-vm-test-${FEDORA}-${GITHUB_RUN_ID:-local}" -q >/dev/null
PUBKEY="$(cat "$SSH_KEY.pub")"

cat > "$WORK_ROOT/user-data" <<EOF
#cloud-config
users:
  - name: fedora
    gecos: Fedora Cloud User
    groups: [wheel, adm, systemd-journal]
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - ${PUBKEY}
  - name: obsidian-test
    uid: 1501
    gecos: Obsidian VM test unprivileged user
    shell: /bin/bash
    lock_passwd: true
    groups: []
ssh_pwauth: false
disable_root: true
EOF

cat > "$WORK_ROOT/meta-data" <<EOF
instance-id: obsidian-vm-test-${FEDORA}-${GITHUB_RUN_ID:-local}
local-hostname: obsidian-test-${FEDORA}
EOF

cat > "$WORK_ROOT/network-config.yaml" <<EOF
version: 2
ethernets:
  mgmt0:
    match:
      macaddress: "${GUEST_MGMT_MAC}"
    dhcp4: true
    dhcp6: false
  test0:
    match:
      macaddress: "${TEST_IFACE_MAC}"
    dhcp4: false
    dhcp6: false
    addresses:
      - ${GUEST_IP}/24
EOF

SEED_DIR="$WORK_ROOT/seed"
rm -rf "$SEED_DIR"
mkdir -p "$SEED_DIR"
cp "$WORK_ROOT/user-data" "$WORK_ROOT/meta-data" "$SEED_DIR/"
cp "$WORK_ROOT/network-config.yaml" "$SEED_DIR/network-config"
genisoimage -quiet -output "$SEED" -volid cidata -joliet -rock "$SEED_DIR"
ls -l "$SEED" | tee "$ART/env/cloud-init-seed.log"

# ---------------------------------------------------------------------------
# 4. Boot the real Fedora guest with QEMU (no automatic accelerator switch).
# ---------------------------------------------------------------------------
echo "--- Launch QEMU (accel=$ACCEL) ---"
if [ "$ACCEL" = "kvm" ]; then
    QEMU_CPU="host"
else
    QEMU_CPU="max"
fi
QEMU_CMD=(
    qemu-system-x86_64
    -name "obsidian-vm-test-${FEDORA}"
    -machine q35
    -accel "$ACCEL"
    -cpu "$QEMU_CPU"
    -smp 2
    -m 2048
    -drive "if=virtio,format=qcow2,file=${OVERLAY}"
    -drive "if=virtio,format=raw,file=${SEED},readonly=on"
    -netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
    -device "virtio-net-pci,netdev=mgmt,mac=${GUEST_MGMT_MAC}"
    -netdev "tap,id=testnet,ifname=${TAP},script=no,downscript=no"
    -device "virtio-net-pci,netdev=testnet,mac=${TEST_IFACE_MAC}"
    -display none
    -monitor none
    -serial "file:$ART/env/qemu-console.log"
    -no-reboot
    -daemonize
    -pidfile "$QEMU_PIDFILE"
)
printf '%s\n' "${QEMU_CMD[*]}" > "$ART/env/qemu-command.txt"
{
    echo "QEMU_ACCEL=$ACCEL"
    echo "QEMU_CPU=$QEMU_CPU"
    qemu-system-x86_64 --version
} > "$ART/env/qemu-environment.txt"

set +e
"${QEMU_CMD[@]}" > "$ART/env/qemu-stdout.log" 2> "$ART/env/qemu-stderr.log"
qrc=$?
set -e
if [ "$qrc" -ne 0 ] || [ ! -s "$QEMU_PIDFILE" ]; then
    echo "QEMU FAILURE: qemu-system-x86_64 did not start (exit $qrc)"
    cat "$ART/env/qemu-stderr.log" || true
    exit 91
fi
echo "QEMU started: pid=$(cat "$QEMU_PIDFILE") accel=$ACCEL cpu=$QEMU_CPU"

# ---------------------------------------------------------------------------
# 5. Wait for SSH (management NIC) and cloud-init.
# ---------------------------------------------------------------------------
echo "--- Wait for guest SSH on management NIC ---"
ssh_ready=0
for i in $(seq 1 300); do
    if guest_ssh true 2>/dev/null; then
        ssh_ready=1
        break
    fi
    if [ -f "$QEMU_PIDFILE" ] && ! kill -0 "$(cat "$QEMU_PIDFILE")" 2>/dev/null; then
        echo "QEMU FAILURE: QEMU process exited during boot"
        cat "$ART/env/qemu-stderr.log" || true
        exit 92
    fi
    if [ $((i % 15)) -eq 0 ]; then
        echo "waiting for guest SSH... ${i}/300"
    fi
    sleep 2
done
if [ "$ssh_ready" -ne 1 ]; then
    echo "GUEST BOOT FAILURE: SSH did not become ready within timeout"
    tail -100 "$ART/env/qemu-console.log" 2>/dev/null || true
    exit 93
fi
echo "Guest SSH is ready"

echo "--- Wait for cloud-init ---"
guest_ssh 'cloud-init status --wait' > "$ART/env/cloud-init-status.txt" 2>&1 || true
cat "$ART/env/cloud-init-status.txt"

for i in $(seq 1 30); do
    if guest_ssh "ip -4 -o addr show | grep -q '${GUEST_IP}/24'"; then
        break
    fi
    sleep 1
done

guest_ssh 'ip -o link show; echo ---ADDR---; ip -4 -o addr show; echo ---ROUTE---; ip route show; echo ---ROUTE-GET---; ip route get 192.0.2.1' \
    > "$ART/env/guest-network.txt" 2>&1 || true
cat "$ART/env/guest-network.txt"
if ! grep -q "src ${GUEST_IP}" "$ART/env/guest-network.txt"; then
    echo "NETWORK FAILURE: guest route to ${PEER_IP} does not use source ${GUEST_IP}"
    exit 75
fi
TEST_IFACE="$(guest_ssh "ip -o -4 addr show | grep '${GUEST_IP}/24' | awk '{print \$2}'" | head -1 | tr -d ' ')"
if [ -z "$TEST_IFACE" ]; then
    echo "NETWORK FAILURE: cannot resolve guest test interface by IP ${GUEST_IP}"
    exit 75
fi
guest_iface_mac="$(guest_ssh "cat /sys/class/net/${TEST_IFACE}/address" | tr -d '[:space:]')"
assert_eq "$guest_iface_mac" "$TEST_IFACE_MAC" "Guest test interface MAC address"
echo "TEST_GUEST_IFACE=$TEST_IFACE" | tee -a "$ART/env/guest-network.txt"

if ! guest_ssh 'sudo -n true'; then
    echo "GUEST ACCESS FAILURE: passwordless sudo is not available for fedora user"
    exit 76
fi

# ---------------------------------------------------------------------------
# 6. Provision guest tools, collect diagnostics.
# ---------------------------------------------------------------------------
echo "--- Guest tool checks ---"
if ! guest_ssh 'sudo sh -c "command -v nft >/dev/null 2>&1"'; then
    echo "nft missing in guest; installing nftables via dnf (management NIC)"
    if ! guest_ssh 'sudo dnf install -y --setopt=install_weak_deps=False nftables' \
        > "$ART/env/guest-dnf-nftables.log" 2>&1; then
        echo "GUEST PROVISION FAILURE: could not install nftables"
        cat "$ART/env/guest-dnf-nftables.log"
        exit 77
    fi
fi
guest_ssh 'sudo sh -c "command -v nft"' | tee "$ART/env/guest-nft-path.txt"

if ! guest_ssh 'sudo sh -c "command -v bpftool >/dev/null 2>&1"'; then
    echo "bpftool missing in guest; attempting dnf install for diagnostics"
    if guest_ssh 'sudo dnf install -y --setopt=install_weak_deps=False bpftool' \
        > "$ART/env/guest-dnf-bpftool.log" 2>&1; then
        echo "bpftool installed"
    else
        echo "NOTE: bpftool package install failed; diagnostics will report bpftool_available=no"
    fi
fi

echo "--- Collect guest diagnostics ---"
if ! guest_ssh 'sudo bash -s' < "$SCRIPTS/guest-diagnostics.sh" \
    > "$ART/env/guest-diagnostics.txt" 2>&1; then
    echo "GUEST DIAGNOSTICS FAILURE: diagnostics script failed"
    cat "$ART/env/guest-diagnostics.txt"
    exit 78
fi
cat "$ART/env/guest-diagnostics.txt"

os_version_id="$(diag_value os_version_id)"
assert_eq "$os_version_id" "$FEDORA" "Guest Fedora release"
arch="$(diag_value architecture)"
assert_eq "$arch" "x86_64" "Guest architecture"
kernel="$(diag_value kernel)"
assert_ne "$kernel" "" "Guest kernel version recorded"
selinux_getenforce="$(diag_value getenforce)"
selinux_enforce_file="$(diag_value selinux_enforce_file)"
if [ "$selinux_getenforce" = "Enforcing" ] ||
    { [ "$selinux_getenforce" = "command-unavailable" ] && [ "$selinux_enforce_file" = "1" ]; }; then
    echo "ASSERT PASS: Guest SELinux is Enforcing (getenforce=$selinux_getenforce, enforce_file=$selinux_enforce_file)"
else
    echo "ASSERTION FAILED: Guest SELinux is not Enforcing (getenforce=$selinux_getenforce, enforce_file=$selinux_enforce_file)" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 7. Prepare unprivileged test user and install X and Y as root.
# ---------------------------------------------------------------------------
echo "--- Prepare unprivileged test user and test binaries ---"
if ! guest_ssh 'id obsidian-test >/dev/null 2>&1'; then
    guest_ssh 'sudo useradd -m -u 1501 -s /bin/bash obsidian-test'
fi
guest_ssh 'sudo usermod -L obsidian-test' >/dev/null 2>&1 || true
test_uid="$(guest_ssh 'id -u obsidian-test' | tr -d '[:space:]')"
assert_eq "$test_uid" "1501" "Unprivileged test user uid"
test_groups="$(guest_ssh 'id -nG obsidian-test' | tr '\n' ' ')"
if echo " $test_groups " | grep -Eq ' (root|wheel|sudo) '; then
    echo "ASSERTION FAILED: obsidian-test is in a privileged group: $test_groups" >&2
    exit 1
fi
echo "ASSERT PASS: obsidian-test requires no privileged groups (groups: $test_groups)"

guest_ssh 'sudo mkdir -p /opt/obsidian-test/bin'
guest_ssh 'sudo chown root:root /opt/obsidian-test /opt/obsidian-test/bin'
guest_ssh 'sudo chmod 0755 /opt/obsidian-test /opt/obsidian-test/bin'
guest_ssh 'sudo tee /opt/obsidian-test/bin/X >/dev/null' < "$BIN_DIR/X"
guest_ssh 'sudo tee /opt/obsidian-test/bin/Y >/dev/null' < "$BIN_DIR/Y"
guest_ssh 'sudo chown root:root /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y'
guest_ssh 'sudo chmod 0755 /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y'
guest_ssh 'sudo stat -c "%U %G %a %i %n" /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y' \
    > "$ART/env/test-binaries.txt"
cat "$ART/env/test-binaries.txt"

bin_field() {
    awk -v p="$1" -v c="$2" '$5 == p { print $c }' "$ART/env/test-binaries.txt"
}
assert_eq "$(bin_field /opt/obsidian-test/bin/X 1)" "root" "X owner"
assert_eq "$(bin_field /opt/obsidian-test/bin/X 2)" "root" "X group"
assert_eq "$(bin_field /opt/obsidian-test/bin/X 3)" "755" "X mode"
assert_eq "$(bin_field /opt/obsidian-test/bin/Y 1)" "root" "Y owner"
assert_eq "$(bin_field /opt/obsidian-test/bin/Y 2)" "root" "Y group"
assert_eq "$(bin_field /opt/obsidian-test/bin/Y 3)" "755" "Y mode"
x_inode="$(bin_field /opt/obsidian-test/bin/X 4)"
y_inode="$(bin_field /opt/obsidian-test/bin/Y 4)"
assert_ne "$x_inode" "$y_inode" "X and Y inode numbers (distinct filesystem copies)"
assert_eq "$(guest_ssh 'sudo sha256sum /opt/obsidian-test/bin/X' | awk '{ print $1 }')" \
    "$(sha256sum "$BIN_DIR/X" | awk '{ print $1 }')" "Installed X SHA-256"
assert_eq "$(guest_ssh 'sudo sha256sum /opt/obsidian-test/bin/Y' | awk '{ print $1 }')" \
    "$(sha256sum "$BIN_DIR/Y" | awk '{ print $1 }')" "Installed Y SHA-256"

if guest_ssh 'sudo -u obsidian-test test -w /opt/obsidian-test/bin/X'; then
    echo "ASSERTION FAILED: X is writable by obsidian-test" >&2
    exit 1
fi
echo "ASSERT PASS: X is not writable by obsidian-test"
if guest_ssh 'sudo -u obsidian-test test -w /opt/obsidian-test/bin/Y'; then
    echo "ASSERTION FAILED: Y is writable by obsidian-test" >&2
    exit 1
fi
echo "ASSERT PASS: Y is not writable by obsidian-test"
if guest_ssh 'sudo -u obsidian-test test -w /opt/obsidian-test/bin'; then
    echo "ASSERTION FAILED: /opt/obsidian-test/bin is writable by obsidian-test" >&2
    exit 1
fi
echo "ASSERT PASS: /opt/obsidian-test/bin is not writable by obsidian-test"
if ! guest_ssh 'sudo -u obsidian-test test -x /opt/obsidian-test/bin/X'; then
    echo "ASSERTION FAILED: X is not executable by obsidian-test" >&2
    exit 1
fi
echo "ASSERT PASS: X is executable by obsidian-test"
if ! guest_ssh 'sudo -u obsidian-test test -x /opt/obsidian-test/bin/Y'; then
    echo "ASSERTION FAILED: Y is not executable by obsidian-test" >&2
    exit 1
fi
echo "ASSERT PASS: Y is executable by obsidian-test"

# ---------------------------------------------------------------------------
# 8. Create the dedicated test-only nftables table inside the guest.
# ---------------------------------------------------------------------------
echo "--- Create test-only nftables table in guest ---"
printf '%s\n' \
    'add table inet obsidian_test' \
    'add chain inet obsidian_test output { type filter hook output priority 0; policy accept; }' |
    guest_ssh 'sudo nft -f -' > "$ART/env/nft-setup.txt" 2>&1 || {
        echo "GUEST NFTABLES FAILURE: could not create test table"
        cat "$ART/env/nft-setup.txt"
        exit 79
    }
guest_ssh 'sudo nft list table inet obsidian_test' > "$ART/env/nft-table-initial.txt"
cat "$ART/env/nft-table-initial.txt"

# ---------------------------------------------------------------------------
# 9. Control helpers.
# ---------------------------------------------------------------------------
start_server() {
    local log="$1"
    rm -f "$SERVER_PIDFILE"
    sudo ip netns exec "$NETNS" sh -c \
        "echo \$\$ > '$SERVER_PIDFILE'; exec '$BIN_DIR/test-server' '$PEER_IP' '$TEST_PORT'" \
        > "$log" 2>&1 &
    SERVER_BG_PID=$!
    for _ in $(seq 1 50); do
        if sudo ip netns exec "$NETNS" ss -ltn 2>/dev/null |
            grep -q "${PEER_IP}:${TEST_PORT}"; then
            return 0
        fi
        if [ -f "$SERVER_PIDFILE" ] &&
            ! sudo kill -0 "$(cat "$SERVER_PIDFILE" 2>/dev/null)" 2>/dev/null; then
            echo "PEER SERVER FAILURE: server exited before listening"
            cat "$log" || true
            exit 82
        fi
        sleep 0.2
    done
    echo "PEER SERVER FAILURE: timeout waiting for ${PEER_IP}:${TEST_PORT} in namespace $NETNS"
    cat "$log" || true
    exit 82
}

start_capture() {
    local pcap="$1" err="$2"
    rm -f "$pcap"
    sudo tcpdump --immediate-mode -i "$TAP" -U -n -s 0 -w "$pcap" \
        "host ${GUEST_IP} and host ${PEER_IP} and tcp port ${TEST_PORT}" \
        >/dev/null 2>"$err" &
    CAPTURE_PID=$!
    sleep 1
    if ! sudo pgrep -x tcpdump >/dev/null 2>&1; then
        echo "CAPTURE FAILURE: tcpdump on host TAP interface $TAP did not start"
        cat "$err" || true
        exit 81
    fi
    echo "External packet capture active on host TAP interface $TAP"
}

run_clients() {
    local dir="$1" c
    local pids=()
    for c in X Y; do
        (
            set +e
            guest_ssh "sudo -u obsidian-test /opt/obsidian-test/bin/${c} ${PEER_IP} ${TEST_PORT}" \
                > "$dir/client-${c}.out" 2> "$dir/client-${c}.err"
            echo $? > "$dir/client-${c}.exit"
        ) &
        pids+=("$!")
    done
    for c in "${pids[@]}"; do
        wait "$c" || true
    done
}

run_control() {
    local control="$1" mode="$2"
    local dir="$ART/controls/$control"
    mkdir -p "$dir"
    echo "=== CONTROL $control (expect: $mode) ==="

    guest_ssh 'sudo nft -a list ruleset' > "$dir/nft-ruleset-before.txt" 2>&1 || true
    guest_ssh 'sudo nft -a list table inet obsidian_test' > "$dir/nft-test-table-before.txt" 2>&1 || true

    start_server "$dir/peer-server.log"
    start_capture "$dir/external-tap-capture.pcap" "$dir/tcpdump.err"
    run_clients "$dir"
    # Let tcpdump drain and write the last packets before stopping it.
    sleep 2
    stop_capture
    stop_server

    guest_ssh 'sudo nft -a list ruleset' > "$dir/nft-ruleset-after.txt" 2>&1 || true
    guest_ssh 'sudo nft -a list table inet obsidian_test' > "$dir/nft-test-table-after.txt" 2>&1 || true

    if [ ! -s "$dir/external-tap-capture.pcap" ]; then
        echo "CAPTURE FAILURE: pcap file missing for control $control"
        exit 81
    fi
    tcpdump -nn -r "$dir/external-tap-capture.pcap" > "$dir/external-tap-capture-decoded.txt" 2> "$dir/tcpdump-decode.err" || true
    tcpdump -nn -A -r "$dir/external-tap-capture.pcap" > "$dir/external-tap-capture-payload.txt" 2>/dev/null || true

    local syn_count total_packets accepted_total accepted_x accepted_y marker_x marker_y rx ry drop_packets
    syn_count="$(tcpdump -nn -r "$dir/external-tap-capture.pcap" \
        "src host ${GUEST_IP} and dst host ${PEER_IP} and tcp dst port ${TEST_PORT} and tcp[tcpflags] & tcp-syn != 0" \
        2>/dev/null | wc -l | tr -d ' ')"
    total_packets="$(tcpdump -nn -r "$dir/external-tap-capture.pcap" 2>/dev/null | wc -l | tr -d ' ')"
    accepted_total="$(grep -c '^ACCEPTED' "$dir/peer-server.log" 2>/dev/null || true)"
    accepted_x="$(grep -c '^ACCEPTED .* client=X ' "$dir/peer-server.log" 2>/dev/null || true)"
    accepted_y="$(grep -c '^ACCEPTED .* client=Y ' "$dir/peer-server.log" 2>/dev/null || true)"
    marker_x="$(grep -a -c 'OBSIDIAN-VM-TEST/1 client=X exe=/opt/obsidian-test/bin/X' "$dir/external-tap-capture.pcap" 2>/dev/null || true)"
    marker_y="$(grep -a -c 'OBSIDIAN-VM-TEST/1 client=Y exe=/opt/obsidian-test/bin/Y' "$dir/external-tap-capture.pcap" 2>/dev/null || true)"
    accepted_total="${accepted_total:-0}"
    accepted_x="${accepted_x:-0}"
    accepted_y="${accepted_y:-0}"
    marker_x="${marker_x:-0}"
    marker_y="${marker_y:-0}"
    rx="$(cat "$dir/client-X.exit" 2>/dev/null || echo missing)"
    ry="$(cat "$dir/client-Y.exit" 2>/dev/null || echo missing)"

    echo "control=$control rx=$rx ry=$ry syn_count=$syn_count total_packets=$total_packets accepted_total=$accepted_total accepted_x=$accepted_x accepted_y=$accepted_y marker_x=$marker_x marker_y=$marker_y"

    if [ "$mode" = "allow" ]; then
        assert_eq "$rx" "1" "Control $control client X exit code"
        assert_eq "$ry" "0" "Control $control client Y exit code"
        assert_contains "$dir/client-X.out" "RESULT=SUCCESS" "Control $control client X result"
        assert_contains "$dir/client-Y.out" "RESULT=SUCCESS" "Control $control client Y result"
        assert_contains "$dir/client-X.out" "LOCAL=${GUEST_IP}:" "Control $control client X local socket address"
        assert_contains "$dir/client-Y.out" "LOCAL=${GUEST_IP}:" "Control $control client Y local socket address"
        assert_contains "$dir/client-X.out" "REMOTE=${PEER_IP}:${TEST_PORT}" "Control $control client X remote socket address"
        assert_contains "$dir/client-Y.out" "REMOTE=${PEER_IP}:${TEST_PORT}" "Control $control client Y remote socket address"
        assert_ge "$syn_count" "2" "Control $control external TAP SYN count from guest"
        assert_ge "$marker_x" "1" "Control $control external capture X payload marker"
        assert_ge "$marker_y" "1" "Control $control external capture Y payload marker"
        assert_eq "$accepted_x" "1" "Control $control peer server X accept count"
        assert_eq "$accepted_y" "1" "Control $control peer server Y accept count"
        assert_contains "$dir/peer-server.log" "client=X exe=/opt/obsidian-test/bin/X" "Control $control peer server X record"
        assert_contains "$dir/peer-server.log" "client=Y exe=/opt/obsidian-test/bin/Y" "Control $control peer server Y record"
        assert_contains "$dir/peer-server.log" "valid=1" "Control $control peer server valid payload"
        assert_contains "$dir/peer-server.log" 'payload="OBSIDIAN-VM-TEST/1' "Control $control peer server payload marker"
    else
        assert_eq "$rx" "11" "Control $control client X exit code (connect timeout)"
        assert_eq "$ry" "11" "Control $control client Y exit code (connect timeout)"
        assert_contains "$dir/client-X.out" "REASON=connect-timeout" "Control $control client X timeout evidence"
        assert_contains "$dir/client-Y.out" "REASON=connect-timeout" "Control $control client Y timeout evidence"
        assert_eq "$syn_count" "0" "Control $control external TAP SYN packets from guest"
        assert_eq "$total_packets" "0" "Control $control external TAP test packets"
        assert_eq "$accepted_total" "0" "Control $control peer server accepted connections"
        assert_eq "$marker_x" "0" "Control $control external capture X payload marker"
        assert_eq "$marker_y" "0" "Control $control external capture Y payload marker"
        drop_packets="$(sed -n 's/.*counter packets \([0-9][0-9]*\).*drop.*/\1/p' "$dir/nft-test-table-after.txt" | head -1)"
        assert_ge "${drop_packets:-0}" "1" "Control $control nftables drop counter inside guest"
        assert_contains "$dir/nft-test-table-after.txt" \
            "ip daddr ${PEER_IP} tcp dport ${TEST_PORT} counter" \
            "Control $control test drop rule present"
    fi
    echo "PASS: Control $control ($mode)" > "$dir/control-result.txt"
    CURRENT_CONTROL=""
}

# ---------------------------------------------------------------------------
# 10. Run Control A, Control B, Control C.
# ---------------------------------------------------------------------------
CURRENT_CONTROL="A"
run_control A allow

CURRENT_CONTROL="B"
printf 'add rule inet obsidian_test output ip daddr %s tcp dport %s counter drop\n' \
    "$PEER_IP" "$TEST_PORT" |
    guest_ssh 'sudo nft -f -' > "$ART/controls/B-nft-add-rule.txt" 2>&1
guest_ssh 'sudo nft -a list table inet obsidian_test' |
    tee "$ART/controls/B-rule-installed.txt"
run_control B block

CURRENT_CONTROL="C"
handle="$(guest_ssh 'sudo nft -a list chain inet obsidian_test output' |
    sed -n 's/.*drop # handle \([0-9][0-9]*\).*/\1/p' | head -1)"
if [ -z "$handle" ]; then
    echo "ASSERTION FAILED: cannot find the dedicated test drop rule handle for removal" >&2
    exit 1
fi
{
    echo "Remove only the dedicated test rule (handle $handle)."
    echo "delete rule inet obsidian_test output handle $handle"
} | tee "$ART/controls/C-rule-removal.txt"
echo "delete rule inet obsidian_test output handle $handle" |
    guest_ssh 'sudo nft -f -' >> "$ART/controls/C-rule-removal.txt" 2>&1
if guest_ssh 'sudo nft -a list chain inet obsidian_test output' | grep -q 'drop'; then
    echo "ASSERTION FAILED: test drop rule is still present after removal" >&2
    exit 1
fi
echo "ASSERT PASS: only the dedicated test drop rule was removed"
run_control C allow

echo "--- All controls A, B, C passed ---"
guest_ssh 'sudo nft list tables' | tee "$ART/env/nft-tables-final.txt"
echo "=== VM TEST PASSED: fedora=$FEDORA accel=$ACCEL ==="
