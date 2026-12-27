#!/usr/bin/env bash
# Runs INSIDE the disposable Fedora guest as root (sudo bash -s).
# Records release, kernel, SELinux and eBPF-readiness diagnostics.
# It does not change firewall, SELinux or networking state.
set -u

echo "=== Obsidian Fedora guest diagnostics ==="
echo "hostname=$(hostname)"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "os_pretty_name=${PRETTY_NAME:-unknown}"
    echo "os_version_id=${VERSION_ID:-unknown}"
    echo "os_id=${ID:-unknown}"
fi
echo "architecture=$(uname -m)"
echo "kernel=$(uname -r)"
echo "kernel_cmdline=$(cat /proc/cmdline 2>/dev/null || echo unknown)"
echo "cpu_count=$(nproc 2>/dev/null || echo unknown)"
echo "memory_total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo unknown)"

echo "--- SELinux ---"
echo "selinux_enforce_file=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo unavailable)"
if command -v getenforce >/dev/null 2>&1; then
    echo "getenforce=$(getenforce)"
else
    echo "getenforce=command-unavailable"
fi
if command -v sestatus >/dev/null 2>&1; then
    sestatus 2>&1 || true
fi

echo "--- BTF ---"
if [ -r /sys/kernel/btf/vmlinux ]; then
    echo "btf_vmlinux=available size_bytes=$(stat -c %s /sys/kernel/btf/vmlinux)"
else
    echo "btf_vmlinux=unavailable"
fi

echo "--- cgroups ---"
echo "cgroup_fs_type=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || echo unknown)"
if [ -r /sys/fs/cgroup/cgroup.controllers ]; then
    echo "cgroup_v2_available=yes"
    echo "cgroup_v2_controllers=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)"
    echo "cgroup2_mounted=$(mount | grep -c 'type cgroup2')"
else
    echo "cgroup_v2_available=no"
fi

echo "--- bpffs ---"
if grep -qw bpf /proc/filesystems 2>/dev/null; then
    echo "bpffs_kernel_support=available"
else
    echo "bpffs_kernel_support=unavailable"
fi
if mount | grep -q 'type bpf'; then
    echo "bpffs_mounted=yes"
    mount | grep 'type bpf'
else
    echo "bpffs_mounted=no"
fi
if [ -d /sys/fs/bpf ]; then
    echo "bpffs_mountpoint=/sys/fs/bpf exists"
else
    echo "bpffs_mountpoint=/sys/fs/bpf missing"
fi

echo "--- bpftool ---"
if command -v bpftool >/dev/null 2>&1; then
    echo "bpftool_available=yes path=$(command -v bpftool)"
    bpftool version 2>&1 || true
    echo "--- bpftool feature probe ---"
    bpftool feature probe 2>&1 || echo "bpftool feature probe failed rc=$?"
else
    echo "bpftool_available=no"
fi

echo "--- nft ---"
if command -v nft >/dev/null 2>&1; then
    echo "nft_available=yes"
    nft --version 2>&1 || true
else
    echo "nft_available=no"
fi

echo "--- network links ---"
ip -o link show 2>&1 || true
echo "--- network addresses ---"
ip -4 -o addr show 2>&1 || true
echo "--- routes ---"
ip route show 2>&1 || true
echo "--- route to test peer 192.0.2.1 ---"
ip route get 192.0.2.1 2>&1 || true
echo "--- test interface resolved by MAC 52:54:00:12:34:10 ---"
found_iface=""
for p in /sys/class/net/*; do
    if [ "$(cat "$p/address" 2>/dev/null || true)" = "52:54:00:12:34:10" ]; then
        found_iface="$(basename "$p")"
        echo "test_iface_by_mac=$found_iface"
    fi
done
if [ -z "$found_iface" ]; then
    echo "test_iface_by_mac=not-found"
fi
echo "=== end diagnostics ==="
