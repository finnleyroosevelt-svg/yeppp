#!/usr/bin/env bash
# Prepare the disposable Fedora 44 guest for the identity experiment.
# Installs only experimental dependencies inside the guest.
set -Eeuo pipefail
LOG="${1:?usage: guest-prepare.sh <log-dir>}"
mkdir -p "$LOG"

echo "=== Guest prepare ==="
date -u
cat /etc/os-release
uname -a
if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)" != "1" ]; then
    echo "FATAL: SELinux is not Enforcing" >&2
    exit 1
fi
echo "SELinux status: enforcing"

echo "--- Installing experimental build and test packages ---"
dnf install -y --setopt=install_weak_deps=False \
    clang llvm libbpf-devel bpftool gcc glibc-devel \
    elfutils-libelf-devel zlib-devel btrfs-progs fsverity-utils \
    python3 gnupg2 util-linux curl tar iproute findutils diffutils \
    procps-ng attr kexec-tools > "$LOG/dnf-install.log" 2>&1 || {
        echo "FATAL: dnf install failed; see $LOG/dnf-install.log" >&2
        tail -80 "$LOG/dnf-install.log" >&2
        exit 1
    }
tail -20 "$LOG/dnf-install.log"
echo "--- Versions ---"
clang --version | head -1
rpm -q libbpf libbpf-devel bpftool btrfs-progs fsverity-utils kernel-core
pkg-config --modversion libbpf 2>/dev/null || true

modprobe loop 2>/dev/null || true
modprobe btrfs 2>/dev/null || true
modprobe overlay 2>/dev/null || true
modprobe binfmt_misc 2>/dev/null || true
echo "GUEST_PREPARE_OK"
