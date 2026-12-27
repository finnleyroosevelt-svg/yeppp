#!/usr/bin/env bash
set -euo pipefail
LOG_DIR="${1:-/var/tmp/obsidian-enforce/logs}"
mkdir -p "$LOG_DIR"
dnf install -y --setopt=install_weak_deps=False \
    clang llvm libbpf-devel bpftool gcc glibc-devel \
    elfutils-libelf-devel zlib-devel nftables iproute tcpdump \
    python3 util-linux procps-ng 2>&1 | tee "$LOG_DIR/dnf-install.log"
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
mkdir -p /opt/obsidian-enforcement /opt/obsidian-test/bin
echo "GUEST_PREPARE_OK"
