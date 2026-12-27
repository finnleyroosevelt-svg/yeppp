#!/usr/bin/env bash
# Stage 3 identity experiment runner.
# Boots one Fedora 44 KVM guest, runs the core experiment twice on the pinned
# image kernel, then installs the pinned updated Fedora 44 kernel, reboots and
# runs the core experiment twice again. No Fedora 45 job is created.
set -Eeuo pipefail

ACCEL="${1:?usage: run-identity-vm.sh <kvm|tcg> <workdir> <artifact-dir>}"
WORK_ROOT="${2:?workdir required}"
ART="${3:?artifact dir required}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPTS="$ROOT/tests/vm/scripts"
SPIKE="$ROOT/spikes/identity/scripts"
source "$SCRIPTS/assertions.sh"

mkdir -p "$ART/env" "$ART/updated-kernel" "$WORK_ROOT"
ART="$(cd "$ART" && pwd)"
WORK_ROOT="$(cd "$WORK_ROOT" && pwd)"
exec > >(tee "$ART/test-run.log") 2>&1

FEDORA=44
LOCK="$ROOT/tests/vm/images/fedora-44.lock.json"
KERNEL_UPDATE_LOCK="$ROOT/spikes/identity/config/kernel-update.lock.json"
NETNS=obs-peer
TAP=tap-obs0
GUEST_IP=192.0.2.10
PEER_IP=192.0.2.1
TEST_PORT=18080
SSH_PORT=2222
TEST_IFACE_MAC=52:54:00:12:34:10
GUEST_MGMT_MAC=52:54:00:aa:bb:01

eval "$(python3 - "$LOCK" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
for k in ["fedora_release", "architecture", "image_name", "image_url",
          "sha256", "key_file", "signing_key_fingerprint",
          "checksum_file_name", "checksum_url", "image_size_bytes",
          "image_version", "signing_key_uid", "fingerprint_trusted_source",
          "official_keyring_url"]:
    print(f"{k.upper()}={shlex.quote(str(d[k]))}")
PY
)"

EXPECTED_UPDATED_KREL="$(python3 - "$KERNEL_UPDATE_LOCK" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["kernel_release"])
PY
)"

case "$ACCEL" in
    kvm) ACCEL_LABEL="KVM (hardware virtualization)" ;;
    tcg) ACCEL_LABEL="TCG (software emulation; real Fedora guest kernel)" ;;
    *) echo "FATAL: unsupported QEMU_ACCEL='$ACCEL'"; exit 64 ;;
esac

echo "=== Obsidian Stage 3 identity feasibility experiment ==="
echo "FEDORA_RELEASE=$FEDORA"
echo "ACCELERATION=$ACCEL"
echo "ACCELERATION_LABEL=$ACCEL_LABEL"
echo "RUN_ID=${GITHUB_RUN_ID:-local}"
echo "RUN_URL=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-augmented-meringue/Linux}/actions/runs/${GITHUB_RUN_ID:-0}"
echo "COMMIT=${GITHUB_SHA:-unknown}"
echo "IMAGE_VERSION=$IMAGE_VERSION"
echo "IMAGE_SHA256=$SHA256"
echo "EXPECTED_UPDATED_KERNEL=$EXPECTED_UPDATED_KREL"

IMAGE_PATH="$WORK_ROOT/image/$IMAGE_NAME"
OVERLAY="$WORK_ROOT/overlay.qcow2"
SEED="$WORK_ROOT/seed.img"
SSH_KEY="$WORK_ROOT/id_ed25519"
QEMU_PIDFILE="$WORK_ROOT/qemu.pid"
SERVER_PIDFILE="$WORK_ROOT/peer-server.pid"
BTRFS_DISK="$WORK_ROOT/btrfs-test.qcow2"
CURRENT_PHASE="setup"
QEMU_STARTED=0

guest_ssh() {
    ssh -i "$SSH_KEY" -p "$SSH_PORT" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=5 -o ConnectionAttempts=1 \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=6 \
        fedora@127.0.0.1 "$@"
}

diag_value() {
    local v
    v="$(grep -m1 "^$1=" "$ART/env/guest-diagnostics.txt" 2>/dev/null || true)"
    printf '%s' "${v#*=}"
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
}

cleanup() {
    set +e
    stop_server
    if [ "$QEMU_STARTED" -eq 1 ] && [ -f "$QEMU_PIDFILE" ]; then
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
    set -e
}

write_result() {
    local verdict="$1"
    ART="$ART" ACCEL="$ACCEL" EXPECTED_UPDATED_KREL="$EXPECTED_UPDATED_KREL" \
        VERDICT="$verdict" CURRENT_PHASE="$CURRENT_PHASE" python3 - <<'PY'
import json, os
art = os.environ["ART"]
verdict = os.environ["VERDICT"]
accel = os.environ["ACCEL"]
label = ("KVM (hardware virtualization)" if accel == "kvm"
         else "TCG (software emulation; real Fedora guest kernel)")
result = {
    "stage": "stage-3-kernel-executable-identity-feasibility",
    "fedora_release": "44",
    "architecture": "x86_64",
    "acceleration": accel,
    "acceleration_label": label,
    "verdict": verdict,
    "failed_phase": os.environ.get("CURRENT_PHASE", "") if verdict != "pass" else "",
    "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
    "run_url": f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
               f"{os.environ.get('GITHUB_REPOSITORY', 'augmented-meringue/Linux')}"
               f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '0')}",
    "commit": os.environ.get("GITHUB_SHA", "unknown"),
    "baseline_commit": "f950457b3828c03afd32b75b1babe11400be76c2",
    "expected_updated_kernel": os.environ.get("EXPECTED_UPDATED_KREL", ""),
}
with open(os.path.join(art, "result.json"), "w") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
with open(os.path.join(art, "summary.txt"), "w") as f:
    f.write(f"Stage 3 identity experiment: {verdict.upper()}\n")
    f.write(f"Fedora release: 44 x86_64\nAcceleration: {accel} - {label}\n")
    f.write(f"Run: {result['run_url']}\nCommit: {result['commit']}\n")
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
    echo "=== IDENTITY EXPERIMENT RESULT: verdict=$verdict rc=$rc phase=$CURRENT_PHASE ==="
    exit "$rc"
}
trap finalize EXIT

# ---------------------------------------------------------------------------
# Host preflight, image verification, network and peer server
# ---------------------------------------------------------------------------
CURRENT_PHASE="host-preflight"
bash "$SCRIPTS/host-preflight.sh" "$ACCEL" "$ART/env"

CURRENT_PHASE="image-verification"
bash "$SCRIPTS/verify-image.sh" "$LOCK" "$WORK_ROOT" "$ART/env"

CURRENT_PHASE="network-setup"
bash "$SCRIPTS/setup-network.sh" | tee "$ART/env/network-setup.txt"

CURRENT_PHASE="peer-server"
rm -f "$SERVER_PIDFILE" "$ART/peer-server.log"
sudo ip netns exec "$NETNS" sh -c \
    "echo \$\$ > '$SERVER_PIDFILE'; exec python3 '$SPIKE/peer_server.py' '$PEER_IP' '$TEST_PORT' '$ART/peer-server.log'" \
    > "$ART/peer-server.stdout" 2>&1 &
for _ in $(seq 1 50); do
    if sudo ip netns exec "$NETNS" ss -ltn 2>/dev/null |
        grep -q "${PEER_IP}:${TEST_PORT}"; then
        break
    fi
    sleep 0.2
done
if ! sudo ip netns exec "$NETNS" ss -ltn 2>/dev/null |
    grep -q "${PEER_IP}:${TEST_PORT}"; then
    echo "FATAL: peer server failed to listen on ${PEER_IP}:${TEST_PORT}"
    cat "$ART/peer-server.stdout" || true
    exit 82
fi
echo "Peer server listening on ${PEER_IP}:${TEST_PORT}"

# ---------------------------------------------------------------------------
# Prepare overlay disk, cloud-init seed and second Btrfs virtual disk
# ---------------------------------------------------------------------------
CURRENT_PHASE="vm-prepare"
rm -f "$OVERLAY" "$SEED" "$SSH_KEY" "$SSH_KEY.pub" "$BTRFS_DISK"
qemu-img create -f qcow2 -F qcow2 -b "$IMAGE_PATH" "$OVERLAY" |
    tee "$ART/env/overlay-create.txt"
qemu-img create -f qcow2 "$BTRFS_DISK" 1G |
    tee "$ART/env/btrfs-disk-create.txt"
ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" \
    -C "obsidian-identity-${GITHUB_RUN_ID:-local}" -q >/dev/null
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
    gecos: Obsidian identity experiment unprivileged user
    shell: /bin/bash
    lock_passwd: true
    groups: []
ssh_pwauth: false
disable_root: true
EOF

cat > "$WORK_ROOT/meta-data" <<EOF
instance-id: obsidian-identity-${GITHUB_RUN_ID:-local}
local-hostname: obsidian-identity-44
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

# ---------------------------------------------------------------------------
# Boot the Fedora 44 guest with the committed accelerator (no fallback)
# ---------------------------------------------------------------------------
CURRENT_PHASE="qemu-boot"
echo "--- Launch QEMU (accel=$ACCEL) ---"
if [ "$ACCEL" = "kvm" ]; then
    QEMU_CPU="host"
else
    QEMU_CPU="max"
fi
QEMU_CMD=(
    qemu-system-x86_64
    -name "obsidian-identity-${FEDORA}"
    -machine q35
    -accel "$ACCEL"
    -cpu "$QEMU_CPU"
    -smp 2
    -m 4096
    -drive "if=virtio,format=qcow2,file=${OVERLAY}"
    -drive "if=virtio,format=qcow2,file=${BTRFS_DISK}"
    -drive "if=virtio,format=raw,file=${SEED},readonly=on"
    -netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
    -device "virtio-net-pci,netdev=mgmt,mac=${GUEST_MGMT_MAC}"
    -netdev "tap,id=testnet,ifname=${TAP},script=no,downscript=no"
    -device "virtio-net-pci,netdev=testnet,mac=${TEST_IFACE_MAC}"
    -display none
    -monitor none
    -serial "file:$ART/env/qemu-console.log"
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
QEMU_STARTED=1
echo "QEMU started: pid=$(cat "$QEMU_PIDFILE") accel=$ACCEL cpu=$QEMU_CPU"

wait_ssh_ready() {
    local tries="${1:-300}" i
    for i in $(seq 1 "$tries"); do
        if guest_ssh true 2>/dev/null; then
            return 0
        fi
        if [ -f "$QEMU_PIDFILE" ] && ! kill -0 "$(cat "$QEMU_PIDFILE")" 2>/dev/null; then
            echo "QEMU FAILURE: QEMU process exited while waiting for SSH"
            cat "$ART/env/qemu-stderr.log" || true
            return 1
        fi
        if [ $((i % 15)) -eq 0 ]; then
            echo "waiting for guest SSH... ${i}/${tries}"
        fi
        sleep 2
    done
    return 1
}

CURRENT_PHASE="guest-boot"
if ! wait_ssh_ready 300; then
    echo "GUEST BOOT FAILURE: SSH did not become ready"
    tail -120 "$ART/env/qemu-console.log" 2>/dev/null || true
    exit 93
fi
echo "Guest SSH is ready"
guest_ssh 'cloud-init status --wait' > "$ART/env/cloud-init-status.txt" 2>&1 || true
cat "$ART/env/cloud-init-status.txt"

for _ in $(seq 1 30); do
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
    echo "GUEST ACCESS FAILURE: passwordless sudo is not available"
    exit 76
fi

CURRENT_PHASE="guest-diagnostics"
guest_ssh 'sudo bash -s' < "$SCRIPTS/guest-diagnostics.sh" \
    > "$ART/env/guest-diagnostics.txt" 2>&1 ||
    { echo "GUEST DIAGNOSTICS FAILURE"; cat "$ART/env/guest-diagnostics.txt"; exit 78; }
os_version_id="$(diag_value os_version_id)"
assert_eq "$os_version_id" "$FEDORA" "Guest Fedora release"
arch="$(diag_value architecture)"
assert_eq "$arch" "x86_64" "Guest architecture"
base_kernel="$(diag_value kernel)"
assert_ne "$base_kernel" "" "Guest base kernel version"
echo "BASE_KERNEL=$base_kernel" | tee "$ART/env/kernel-versions.txt"
selinux_getenforce="$(diag_value getenforce)"
selinux_enforce_file="$(diag_value selinux_enforce_file)"
if [ "$selinux_getenforce" = "Enforcing" ] ||
    { [ "$selinux_getenforce" = "command-unavailable" ] && [ "$selinux_enforce_file" = "1" ]; }; then
    echo "ASSERT PASS: Guest SELinux is Enforcing"
else
    echo "ASSERTION FAILED: Guest SELinux is not Enforcing (getenforce=$selinux_getenforce, enforce_file=$selinux_enforce_file)" >&2
    exit 1
fi
btrfs_dev=/dev/vdb
if ! guest_ssh 'test -b /dev/vdb'; then
    echo "FATAL: second virtio disk /dev/vdb is not present for Btrfs test"
    guest_ssh 'lsblk -o NAME,TYPE,MOUNTPOINT,SIZE' || true
    exit 80
fi
root_src="$(guest_ssh 'findmnt -no SOURCE /' | tr -d '\r\n')"
if [[ "$root_src" == *"$btrfs_dev"* ]]; then
    echo "FATAL: resolved Btrfs device $btrfs_dev is the root filesystem device"
    exit 80
fi
echo "BTRFS_TEST_DEVICE=$btrfs_dev" | tee -a "$ART/env/kernel-versions.txt"

# ---------------------------------------------------------------------------
# Copy experimental sources and key material into the guest
# ---------------------------------------------------------------------------
CURRENT_PHASE="guest-source-copy"
tar -C "$ROOT" -czf - \
    spikes/identity \
    tests/vm/keys/fedora-44-primary.asc \
    tests/vm/images/fedora-44.lock.json |
    guest_ssh 'sudo rm -rf /opt/obsidian-identity/repo && sudo mkdir -p /opt/obsidian-identity/repo && sudo tar -C /opt/obsidian-identity/repo -xzf - && sudo chown -R root:root /opt/obsidian-identity/repo'
echo "Copied experimental sources to guest /opt/obsidian-identity/repo"

CURRENT_PHASE="guest-prepare"
set +e
guest_ssh 'sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/guest-prepare.sh /var/tmp/obs-identity/logs' \
    > "$ART/env/guest-prepare.log" 2>&1
prep_rc=$?
set -e
cat "$ART/env/guest-prepare.log"
if [ "$prep_rc" -ne 0 ]; then
    echo "FATAL: guest preparation failed (rc=$prep_rc)"
    exit 81
fi

pull_guest_dir() {
    local guest_path="$1" dest="$2"
    mkdir -p "$dest"
    guest_ssh "sudo tar -C '$(dirname "$guest_path")' -czf - '$(basename "$guest_path")'" |
        tar --no-same-owner -C "$dest" --strip-components=1 -xzf -
}

run_phase() {
    local label="$1"
    local build_dir="$2"
    local phase_art="$ART/$label"
    mkdir -p "$phase_art"

    CURRENT_PHASE="$label-build"
    echo "--- [$label] Compile eBPF and tools inside Fedora 44 guest ---"
    set +e
    guest_ssh "sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/guest-build.sh /opt/obsidian-identity/repo '$build_dir'" \
        > "$phase_art/guest-build.log" 2>&1
    build_rc=$?
    set -e
    cat "$phase_art/guest-build.log"
    if [ "$build_rc" -ne 0 ]; then
        echo "FATAL: guest build failed for phase $label (rc=$build_rc)"
        exit 1
    fi

    CURRENT_PHASE="$label-helper-matrix"
    echo "--- [$label] Helper/program-type availability matrix ---"
    local matrix_out="/var/tmp/obs-identity/out/helper-matrix-$label"
    set +e
    guest_ssh "sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/helper-matrix.sh /opt/obsidian-identity/repo '$build_dir' '$matrix_out'" \
        > "$phase_art/helper-matrix-runner.log" 2>&1
    matrix_rc=$?
    set -e
    cat "$phase_art/helper-matrix-runner.log"
    if [ "$matrix_rc" -ne 0 ]; then
        echo "FATAL: helper matrix failed for phase $label (rc=$matrix_rc)"
        exit 1
    fi
    pull_guest_dir "$matrix_out" "$phase_art/helper-matrix"

    local pass=1
    for pass in 1 2; do
        local pass_name="${label}-pass${pass}"
        CURRENT_PHASE="$pass_name"
        echo "--- [$label] Running experiment pass $pass ---"
        set +e
        guest_ssh "sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/guest-run-pass.sh '$pass_name' '$build_dir' '$btrfs_dev'" \
            > "$phase_art/pass${pass}-runner.log" 2>&1
        pass_rc=$?
        set -e
        tail -120 "$phase_art/pass${pass}-runner.log" || true
        local pass_out="/var/tmp/obs-identity/out/$pass_name"
        if guest_ssh "sudo test -d '$pass_out'"; then
            pull_guest_dir "$pass_out" "$phase_art/pass${pass}"
        fi
        if [ "$pass_rc" -ne 0 ]; then
            echo "FATAL: experiment pass $pass_name failed (rc=$pass_rc)"
            exit 1
        fi
        CURRENT_PHASE="$pass_name-analysis"
        python3 "$ROOT/spikes/identity/scripts/analyze.py" \
            "$phase_art/pass${pass}" | tee "$phase_art/pass${pass}/analysis-run.log"
    done
}

# ---------------------------------------------------------------------------
# Phase 1: existing pinned image kernel (two passes)
# ---------------------------------------------------------------------------
run_phase "base" "/var/tmp/obs-identity/build-base"

# ---------------------------------------------------------------------------
# Phase 2: pinned updated Fedora 44 kernel (install, verify, reboot, two passes)
# ---------------------------------------------------------------------------
CURRENT_PHASE="updated-kernel-install"
echo "--- Installing pinned updated Fedora 44 kernel ---"
set +e
guest_ssh "sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/guest-install-updated-kernel.sh '/opt/obsidian-identity/repo/spikes/identity/config/kernel-update.lock.json' '/opt/obsidian-identity/repo/tests/vm/keys/fedora-44-primary.asc'" \
    > "$ART/updated-kernel/install.log" 2>&1
install_rc=$?
set -e
cat "$ART/updated-kernel/install.log"
if [ "$install_rc" -ne 0 ]; then
    echo "FATAL: updated kernel verification/install failed (rc=$install_rc)"
    {
        echo "install_rc=$install_rc"
        if [ -f "$QEMU_PIDFILE" ] && kill -0 "$(cat "$QEMU_PIDFILE")" 2>/dev/null; then
            echo "qemu_alive=yes"
        else
            echo "qemu_alive=no"
        fi
        guest_ssh 'uptime; free -m; df -h / /var/tmp; sudo dmesg | tail -80; sudo journalctl -b -n 80 --no-pager; ps -ef | head -40' \
            2>&1 || echo "guest_reconnect_failed rc=$?"
    } > "$ART/updated-kernel/install-failure-guest.log" 2>&1 || true
    cat "$ART/updated-kernel/install-failure-guest.log" || true
    tail -80 "$ART/env/qemu-console.log" 2>/dev/null || true
    exit 1
fi
guest_ssh 'sudo cat /var/tmp/obs-identity/update-kernel/rpm-checksig.txt' \
    > "$ART/updated-kernel/rpm-checksig.txt" 2>/dev/null || true
guest_ssh 'sudo cat /var/tmp/obs-identity/update-kernel/rpm-signatures.txt' \
    > "$ART/updated-kernel/rpm-signatures.txt" 2>/dev/null || true
guest_ssh 'sudo cat /var/tmp/obs-identity/update-kernel/dracut.log' \
    > "$ART/updated-kernel/dracut.log" 2>/dev/null || true

CURRENT_PHASE="updated-kernel-reboot"
echo "--- Rebooting guest into pinned updated kernel $EXPECTED_UPDATED_KREL ---"
set +e
# Boot the pinned kernel directly with kexec to avoid GRUB default-selection
# issues on the Fedora cloud image. Fall back to a normal reboot if needed.
echo "--- kexec diagnostics ---"
guest_ssh 'command -v kexec || true; ls -l /usr/sbin/kexec /sbin/kexec /usr/bin/kexec 2>&1 || true; /usr/sbin/kexec --version 2>&1 || true' || true
set +e
guest_ssh "sudo /usr/sbin/kexec -l /boot/vmlinuz-$EXPECTED_UPDATED_KREL --initrd=/boot/initramfs-$EXPECTED_UPDATED_KREL.img --reuse-cmdline"
rc=$?
echo "kexec load rc=$rc"
if [ "$rc" -eq 0 ]; then
    guest_ssh 'sudo systemctl kexec' >/dev/null 2>&1
else
    echo "kexec direct boot failed (rc=$rc); falling back to systemctl reboot"
    timeout 30 guest_ssh 'sudo systemctl reboot' >/dev/null 2>&1 || true
fi
set -e
set -e
sleep 5
rebooted=0
for i in $(seq 1 90); do
    if [ -f "$QEMU_PIDFILE" ] && ! kill -0 "$(cat "$QEMU_PIDFILE")" 2>/dev/null; then
        echo "QEMU FAILURE: QEMU exited during guest reboot"
        cat "$ART/env/qemu-stderr.log" || true
        exit 94
    fi
    if grep -q 'Failed to boot both default and fallback entries' "$ART/env/qemu-console.log" 2>/dev/null; then
        echo "FATAL: GRUB failed to boot updated kernel"
        tail -80 "$ART/env/qemu-console.log" 2>/dev/null || true
        exit 95
    fi
    got_kernel="$(guest_ssh 'uname -r' 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$got_kernel" = "$EXPECTED_UPDATED_KREL" ]; then
        rebooted=1
        break
    fi
    if [ $((i % 10)) -eq 0 ]; then
        echo "waiting for updated kernel $EXPECTED_UPDATED_KREL (seen='$got_kernel')... ${i}/90"
    fi
    sleep 2
done
if [ "$rebooted" -ne 1 ]; then
    echo "FATAL: guest did not boot pinned updated kernel $EXPECTED_UPDATED_KREL"
    tail -120 "$ART/env/qemu-console.log" 2>/dev/null || true
    exit 95
fi
updated_kernel="$(guest_ssh 'uname -r' | tr -d '\r\n')"
assert_eq "$updated_kernel" "$EXPECTED_UPDATED_KREL" "Guest updated kernel version"
echo "UPDATED_KERNEL=$updated_kernel" | tee -a "$ART/env/kernel-versions.txt"
if [ "$(guest_ssh 'cat /sys/fs/selinux/enforce' | tr -d '[:space:]')" != "1" ]; then
    echo "FATAL: SELinux is not Enforcing after updated kernel reboot"
    exit 1
fi
timeout 120 guest_ssh 'cloud-init status --wait' > "$ART/updated-kernel/cloud-init-after-reboot.txt" 2>&1 || true
guest_ssh 'ip -4 -o addr show; ip route get 192.0.2.1' \
    > "$ART/updated-kernel/network-after-reboot.txt" 2>&1 || true
if ! guest_ssh "ip -4 -o addr show | grep -q '${GUEST_IP}/24'"; then
    echo "FATAL: guest test network did not return after reboot"
    cat "$ART/updated-kernel/network-after-reboot.txt" || true
    exit 96
fi
guest_ssh "sudo bash /opt/obsidian-identity/repo/spikes/identity/scripts/guest-prepare.sh /var/tmp/obs-identity/logs" \
    >> "$ART/updated-kernel/guest-prepare-after-reboot.log" 2>&1 || {
        echo "FATAL: guest prepare failed after reboot"
        cat "$ART/updated-kernel/guest-prepare-after-reboot.log"
        exit 97
    }

run_phase "updated" "/var/tmp/obs-identity/build-updated"

echo "--- All base and updated kernel passes complete ---"
CURRENT_PHASE="complete"
guest_ssh 'sudo cat /sys/fs/selinux/enforce; uname -r' \
    > "$ART/env/final-guest-state.txt" 2>&1 || true
echo "=== STAGE 3 EXPERIMENT PASSED: fedora=44 accel=$ACCEL base=$base_kernel updated=$updated_kernel ==="
