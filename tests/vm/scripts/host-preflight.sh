#!/usr/bin/env bash
# Host preflight for the Fedora VM test harness.
# Verifies the requested accelerator and records CPU/virtualization data.
# If QEMU_ACCEL=kvm and KVM is unavailable or unusable, this script fails.
set -Eeuo pipefail

ACCEL="${1:?usage: host-preflight.sh <kvm|tcg> <output-dir>}"
OUT="${2:?output directory required}"
mkdir -p "$OUT"
LOG="$OUT/host-preflight.txt"
exec > >(tee "$LOG") 2>&1

echo "=== Obsidian VM test harness: host preflight ==="
date -u
echo "QEMU_ACCEL (committed config): $ACCEL"
case "$ACCEL" in
    kvm) echo "ACCELERATION_LABEL=KVM (hardware virtualization)" ;;
    tcg) echo "ACCELERATION_LABEL=TCG (software emulation)" ;;
    *)
        echo "FATAL: unsupported QEMU_ACCEL='$ACCEL' (allowed: kvm, tcg)"
        exit 64
        ;;
esac

echo "Runner OS: ${ImageOS:-unknown} ${ImageVersion:-unknown}"
echo "Runner arch: ${RUNNER_ARCH:-$(uname -m)}"
echo "Runner name: ${RUNNER_NAME:-unknown}"
echo "--- uname ---"
uname -a
echo "--- CPU count ---"
nproc
echo "--- lscpu ---"
lscpu || true
echo "--- CPU virtualization flag (vmx/svm) ---"
grep -m1 -oE '\b(vmx|svm)\b' /proc/cpuinfo || echo "none"
echo "--- virt detection ---"
systemd-detect-virt || true
echo "--- kernel kvm modules ---"
lsmod | grep -i kvm || echo "no kvm modules listed"

# Give the runner user access to /dev/kvm on a GitHub-hosted x86_64 runner.
if [ ! -e /dev/kvm ]; then
    for mod in kvm kvm_intel kvm_amd; do
        sudo modprobe "$mod" 2>/dev/null || true
    done
fi
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' |
    sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules 2>/dev/null || true
sudo udevadm trigger --name-match=kvm 2>/dev/null || true
sleep 1

echo "--- /dev/kvm ---"
if [ -e /dev/kvm ]; then
    ls -l /dev/kvm
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        echo "KVM_DEVICE_ACCESS=readable_and_writable"
    else
        echo "KVM_DEVICE_ACCESS=permission_denied"
    fi
else
    echo "KVM_DEVICE_ACCESS=/dev/kvm does not exist"
fi

echo "--- QEMU version ---"
qemu-system-x86_64 --version

probe_qemu() {
    local accel="$1" cpu="$2"
    local out rc
    set +e
    out=$(printf '{"execute":"qmp_capabilities"}\n{"execute":"quit"}\n' |
        timeout 30 qemu-system-x86_64 -machine q35 -accel "$accel" -cpu "$cpu" \
            -m 128 -S -nodefaults -display none -qmp stdio 2>&1)
    rc=$?
    set -e
    printf '%s\n' "$out"
    return "$rc"
}

echo "--- QEMU accelerator probe (requested: $ACCEL) ---"
if [ "$ACCEL" = "kvm" ]; then
    PROBE_CPU="host"
else
    PROBE_CPU="max"
fi
set +e
PROBE_OUT="$(probe_qemu "$ACCEL" "$PROBE_CPU" 2>&1)"
PROBE_RC=$?
set -e
printf '%s\n' "$PROBE_OUT"
echo "QEMU_ACCEL_PROBE_RC=$PROBE_RC"

if [ "$ACCEL" = "kvm" ]; then
    if [ ! -e /dev/kvm ]; then
        echo "FATAL: KVM required but /dev/kvm does not exist on this runner."
        echo "KVM_ERROR: /dev/kvm is missing; the runner does not expose nested virtualization."
        exit 1
    fi
    if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
        echo "FATAL: KVM required but /dev/kvm is not readable and writable by $(id -un)."
        echo "KVM_ERROR: permission denied on /dev/kvm."
        exit 1
    fi
    if [ "$PROBE_RC" -ne 0 ] || ! grep -q '"QMP"' <<<"$PROBE_OUT"; then
        echo "FATAL: QEMU could not use KVM acceleration (probe exit $PROBE_RC)."
        echo "KVM_ERROR: exact QEMU error output is shown above."
        exit 1
    fi
    echo "PREFLIGHT_RESULT=PASS (KVM is available and QEMU used KVM)"
else
    if [ "$PROBE_RC" -ne 0 ] || ! grep -q '"QMP"' <<<"$PROBE_OUT"; then
        echo "FATAL: QEMU could not start in TCG mode (probe exit $PROBE_RC)."
        exit 1
    fi
    echo "PREFLIGHT_RESULT=PASS (TCG software-emulated guest; NOT KVM)"
    echo "NOTE: TCG was selected only by the committed config tests/vm/config/acceleration.env."
fi
