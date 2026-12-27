#!/usr/bin/env bash
# Run one complete identity experiment pass inside the Fedora 44 guest.
#
# Arguments:
#   1  pass name (for example base-pass1 or updated-pass2)
#   2  build directory containing guest-compiled binaries/BPF objects
#   3  dedicated Btrfs test block device (for example /dev/vdb)
set -Eeuo pipefail

PASS="${1:?usage: guest-run-pass.sh <pass> <build-dir> <btrfs-dev>}"
BUILD="${2:?build dir required}"
BTRFS_DEV="${3:?btrfs device required}"

IP=192.0.2.1
PORT=18080
TEST_USER=obsidian-test
TEST_UID=1501
ROOT_OPT=/opt/obsidian-identity
BIN="$ROOT_OPT/bin"
LIB="$ROOT_OPT/lib"
CASES="$ROOT_OPT/cases"
REPO="$ROOT_OPT/repo"
OUT="/var/tmp/obs-identity/out/$PASS"
BTRFS_MNT=/mnt/obs-btrfs
OVERLAY_MNT=/mnt/obs-identity-overlay

rm -rf "$OUT"
mkdir -p "$OUT"/{env,kernel,btrfs,cases,events,spoof,security,lifecycle,perf,lsm,fsverity}
exec > >(tee "$OUT/run.log") 2>&1

echo "=== Identity experiment pass: $PASS ==="
date -u
echo "KERNEL=$(uname -r)"
echo "OS=$(grep PRETTY_NAME /etc/os-release | cut -d= -f2-)"
echo "PASS=$PASS"

fatal() {
    echo "FATAL: $*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Guest environment and kernel diagnostics
# ---------------------------------------------------------------------------
echo "--- Collecting kernel and security environment ---"
{
    echo "kernel=$(uname -r)"
    echo "uname=$(uname -a)"
    echo "os_pretty_name=$(grep PRETTY_NAME /etc/os-release | cut -d= -f2-)"
    echo "os_version_id=$(grep VERSION_ID /etc/os-release | cut -d= -f2-)"
    echo "selinux_enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo unavailable)"
    if command -v getenforce >/dev/null 2>&1; then
        echo "getenforce=$(getenforce)"
    else
        echo "getenforce=command-unavailable"
    fi
    echo "lsm_file=$(cat /sys/kernel/security/lsm 2>/dev/null || echo unavailable)"
    echo "cmdline=$(cat /proc/cmdline)"
    echo "cpu_count=$(nproc)"
    echo "memory_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
    echo "btf_vmlinux_bytes=$(stat -c %s /sys/kernel/btf/vmlinux 2>/dev/null || echo unavailable)"
    echo "bpftool=$(bpftool version 2>&1 | tr '\n' ' ')"
    echo "clang=$(clang --version | head -1)"
    echo "libbpf=$(pkg-config --modversion libbpf 2>/dev/null || rpm -q libbpf)"
    echo "unprivileged_userns_clone=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo not-present)"
    echo "max_user_namespaces=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo unavailable)"
    echo "yama_ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo unavailable)"
} > "$OUT/env/environment.txt"
cat "$OUT/env/environment.txt"

CONFIG_SRC=""
if [ -r "/boot/config-$(uname -r)" ]; then
    CONFIG_SRC="/boot/config-$(uname -r)"
elif [ -r /proc/config.gz ]; then
    zcat /proc/config.gz > "$OUT/kernel/config.gz.txt"
    CONFIG_SRC="$OUT/kernel/config.gz.txt"
fi
if [ -n "$CONFIG_SRC" ]; then
    grep -E '^CONFIG_(CHECKPOINT_RESTORE|USER_NS|SECURITY|SECURITY_SELINUX|BPF_LSM|BPF_SYSCALL|BTRFS_FS|BTRFS_FS_VERITY|FS_VERITY|OVERLAY_FS|BINFMT_MISC|IKCONFIG)=' \
        "$CONFIG_SRC" > "$OUT/kernel/config.txt" || true
else
    echo "kernel config unavailable" > "$OUT/kernel/config.txt"
fi
cat "$OUT/kernel/config.txt"
ls /sys/kernel/btf/ > "$OUT/kernel/btf-modules.txt" 2>&1 || true
grep -E 'struct (fsverity_info|btrfs_inode|btrfs_root|super_block) ' \
    "$BUILD/vmlinux.h" > "$OUT/kernel/btf-structs.txt" 2>/dev/null || true
{
    echo "--- BTF structs in vmlinux.h ---"
    cat "$OUT/kernel/btf-structs.txt"
    echo "--- BTF modules ---"
    cat "$OUT/kernel/btf-modules.txt"
} > "$OUT/kernel/diagnostics.txt"

# ---------------------------------------------------------------------------
# Unprivileged test user and immutable installed test binaries
# ---------------------------------------------------------------------------
if ! id "$TEST_USER" >/dev/null 2>&1; then
    useradd -m -u "$TEST_UID" -s /bin/bash "$TEST_USER"
fi
usermod -L "$TEST_USER" >/dev/null 2>&1 || true
test "$(id -u "$TEST_USER")" = "$TEST_UID" ||
    fatal "test user uid is not $TEST_UID"
groups="$(id -nG "$TEST_USER")"
if echo " $groups " | grep -Eq ' (root|wheel|sudo) '; then
    fatal "test user is in a privileged group: $groups"
fi
echo "Test user: $TEST_USER uid=$(id -u "$TEST_USER") groups=$groups"

rm -rf "$BIN" "$LIB" "$CASES"
mkdir -p "$BIN" "$LIB" "$CASES"
cp "$BUILD/X" "$BUILD/Y" "$BUILD/lifecycle" "$BUILD/pid_reuse" \
    "$BUILD/ptrace_test" "$BUILD/sock_sender" "$BUILD/sock_receiver" \
    "$BUILD/bench" "$BIN/"
cp "$BUILD/prctl_spoof" "$BIN/Yspoof"
cp "$BUILD/libevil.so" "$LIB/libevil.so"
cp "$BUILD/libspoof.so" "$LIB/libspoof.so"
chown -R root:root "$ROOT_OPT" "$BIN" "$LIB" "$CASES"
chmod 0755 "$ROOT_OPT" "$BIN" "$LIB" "$CASES"
chmod 0755 "$BIN"/*.so "$BIN"/* 2>/dev/null || true
chmod 0644 "$LIB/libevil.so" "$LIB/libspoof.so"
chmod 0755 "$CASES"

if runuser -u "$TEST_USER" -- test -w "$BIN" ||
    runuser -u "$TEST_USER" -- test -w "$BIN/X" ||
    runuser -u "$TEST_USER" -- test -w "$BIN/Y" ||
    runuser -u "$TEST_USER" -- test -w "$BIN/Yspoof"; then
    fatal "test binaries/directories are writable by $TEST_USER"
fi
if ! runuser -u "$TEST_USER" -- test -x "$BIN/X"; then
    fatal "X is not executable by $TEST_USER"
fi

# ---------------------------------------------------------------------------
# Separate disposable Btrfs virtual disk
# ---------------------------------------------------------------------------
echo "--- Preparing dedicated Btrfs virtual disk $BTRFS_DEV ---"
root_src="$(findmnt -no SOURCE / 2>/dev/null || true)"
echo "Root filesystem source: $root_src"
echo "Btrfs test device: $BTRFS_DEV"
if [ ! -b "$BTRFS_DEV" ]; then
    fatal "dedicated Btrfs device $BTRFS_DEV is not a block device"
fi
if [ -n "$root_src" ] && [[ "$root_src" == *"$BTRFS_DEV"* ]]; then
    fatal "refusing to format root filesystem device $BTRFS_DEV"
fi
lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE > "$OUT/btrfs/lsblk.txt" 2>&1 || true
umount "$BTRFS_MNT" 2>/dev/null || true
mkfs.btrfs -f -L obsidian-btrfs-test "$BTRFS_DEV" > "$OUT/btrfs/mkfs.log" 2>&1 ||
    fatal "mkfs.btrfs failed"
mkdir -p "$BTRFS_MNT"
mount -t btrfs "$BTRFS_DEV" "$BTRFS_MNT" > "$OUT/btrfs/mount.log" 2>&1 ||
    fatal "mounting Btrfs test disk failed"
chmod 0755 "$BTRFS_MNT"
btrfs subvolume create "$BTRFS_MNT/subvolX" > "$OUT/btrfs/subvol-create.txt" 2>&1
btrfs subvolume create "$BTRFS_MNT/subvolY" >> "$OUT/btrfs/subvol-create.txt" 2>&1
cp "$BIN/X" "$BTRFS_MNT/subvolX/X"
cp "$BIN/Y" "$BTRFS_MNT/subvolY/Y"
chmod 0755 "$BTRFS_MNT/subvolX/X" "$BTRFS_MNT/subvolY/Y"
chown root:root "$BTRFS_MNT/subvolX/X" "$BTRFS_MNT/subvolY/Y"
chmod 0755 "$BTRFS_MNT/subvolX" "$BTRFS_MNT/subvolY"

btrfs subvolume snapshot -r "$BTRFS_MNT/subvolX" "$BTRFS_MNT/snapX" \
    > "$OUT/btrfs/snapshot.txt" 2>&1 || echo "SNAPSHOT_FAIL" >> "$OUT/btrfs/snapshot.txt"
ln "$BTRFS_MNT/subvolX/X" "$BTRFS_MNT/subvolX/X_hard"
ln -s ../subvolX/X "$BTRFS_MNT/subvolY/X_sym"

x_ino="$(stat -c %i "$BTRFS_MNT/subvolX/X")"
y_ino="$(stat -c %i "$BTRFS_MNT/subvolY/Y")"
x_rootid="$(btrfs inspect-internal rootid "$BTRFS_MNT/subvolX/X" 2>/dev/null || echo unavailable)"
y_rootid="$(btrfs inspect-internal rootid "$BTRFS_MNT/subvolY/Y" 2>/dev/null || echo unavailable)"
snap_rootid="$(btrfs inspect-internal rootid "$BTRFS_MNT/snapX/X" 2>/dev/null || echo unavailable)"
fs_uuid="$(blkid -s UUID -o value "$BTRFS_DEV" 2>/dev/null || echo unavailable)"
{
    echo "btrfs_device=$BTRFS_DEV"
    echo "fs_uuid=$fs_uuid"
    echo "x_path=$BTRFS_MNT/subvolX/X"
    echo "y_path=$BTRFS_MNT/subvolY/Y"
    echo "x_inode=$x_ino"
    echo "y_inode=$y_ino"
    echo "inode_collision=$( [ "$x_ino" = "$y_ino" ] && echo yes || echo no )"
    echo "x_subvol_id=$x_rootid"
    echo "y_subvol_id=$y_rootid"
    echo "subvol_ids_differ=$( [ "$x_rootid" != "$y_rootid" ] && echo yes || echo no )"
    echo "snapshot_x_subvol_id=$snap_rootid"
    echo "snapshot_x_inode=$(stat -c %i "$BTRFS_MNT/snapX/X" 2>/dev/null || echo unavailable)"
    echo "x_sha256=$(sha256sum "$BIN/X" | awk '{print $1}')"
    echo "y_sha256=$(sha256sum "$BIN/Y" | awk '{print $1}')"
} > "$OUT/btrfs/collision-metadata.txt"
cat "$OUT/btrfs/collision-metadata.txt"
btrfs subvolume list "$BTRFS_MNT" > "$OUT/btrfs/subvolume-list.txt" 2>&1 || true
btrfs filesystem show "$BTRFS_DEV" > "$OUT/btrfs/filesystem-show.txt" 2>&1 || true
cat "$OUT/btrfs/filesystem-show.txt"

# ---------------------------------------------------------------------------
# Case helpers
# ---------------------------------------------------------------------------
INDEX="$OUT/cases/index.tsv"
printf 'case_id\tpath\tpid\trc\tproc_exe\tsha256\tuserspace_stat\n' > "$INDEX"

record_idclient_case() {
    local cid="$1" exe="$2" out="$3" err="$4" rc="$5"
    local pid exe_seen sha statinfo
    pid="$(sed -n 's/^CASE=.* PID=\([0-9][0-9]*\).*/\1/p' "$out" 2>/dev/null | head -1)"
    exe_seen="$(sed -n 's/^CASE=.* EXE=\(.*\)$/\1/p' "$out" 2>/dev/null | head -1)"
    sha="$(sha256sum "$exe" 2>/dev/null | awk '{print $1}' || echo missing)"
    statinfo="$(stat -L -c 'dev=%d(%D) ino=%i mode=%a size=%s' "$exe" 2>/dev/null || echo missing)"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$cid" "$exe" "${pid:-NA}" "$rc" "${exe_seen:-NA}" \
        "${sha:-missing}" "$statinfo" >> "$INDEX"
    echo "CASE_DONE id=$cid path=$exe pid=${pid:-NA} rc=$rc proc_exe=${exe_seen:-NA}"
}

run_idclient() {
    local cid="$1" exe="$2"
    shift 2
    local out="$OUT/cases/$cid.out" err="$OUT/cases/$cid.err"
    set +e
    runuser -u "$TEST_USER" -- "$exe" "$cid" "$IP" "$PORT" "$@" \
        > "$out" 2> "$err"
    local rc=$?
    set -e
    record_idclient_case "$cid" "$exe" "$out" "$err" "$rc"
}

run_lifecycle() {
    local mode="$1" cid="$2"
    shift 2
    local out="$OUT/lifecycle/$cid.out" err="$OUT/lifecycle/$cid.err"
    set +e
    runuser -u "$TEST_USER" -- "$BIN/lifecycle" "$mode" "$IP" "$PORT" "$cid" "$@" \
        > "$out" 2> "$err"
    local rc=$?
    set -e
    echo "LIFECYCLE_DONE mode=$mode case=$cid rc=$rc"
}

# ---------------------------------------------------------------------------
# Test scripts and overlay/bind preparation
# ---------------------------------------------------------------------------
mkdir -p "$CASES"/{copy,hardlink,symlink,bind,rename,inplace,atomic} \
    "$CASES/overlay"/{lower,upper,work,merged}
chmod -R 0755 "$CASES"

cp "$BIN/X" "$CASES/copy/X_identical_copy"
chmod 0755 "$CASES/copy/X_identical_copy"
ln "$BIN/X" "$CASES/hardlink/X_hardlink"
ln -s "$BIN/X" "$CASES/symlink/X_symlink"
touch "$CASES/bind/X_bind"
chmod 0755 "$CASES/bind/X_bind"
cp "$BIN/X" "$CASES/overlay/lower/X"
chmod 0755 "$CASES/overlay/lower/X"

cat > "$CASES/script_python.py" <<'PY'
#!/usr/bin/python3
import os, socket
case = "script_python"
exe = os.readlink("/proc/self/exe")
print(f"CASE={case} CLIENT=PY PID={os.getpid()} EXE={exe} SCRIPT={__file__}", flush=True)
s = socket.create_connection(("192.0.2.1", 18080))
s.sendall(f"OBSIDIAN-IDENTITY/1 case={case} client=PY pid={os.getpid()} script={__file__}\n".encode())
s.recv(256)
print(f"RESULT=SUCCESS case={case}", flush=True)
PY
chmod 0755 "$CASES/script_python.py"

cat > "$CASES/script_bash.sh" <<'SH'
#!/bin/bash
case=script_bash
exe="$(readlink /proc/self/exe)"
echo "CASE=$case CLIENT=BASH PID=$$ EXE=$exe SCRIPT=$0"
exec 3<>/dev/tcp/192.0.2.1/18080
printf 'OBSIDIAN-IDENTITY/1 case=%s client=BASH pid=%s script=%s\n' "$case" "$$" "$0" >&3
IFS= read -r ack <&3 || true
echo "RESULT=SUCCESS case=$case"
SH
chmod 0755 "$CASES/script_bash.sh"

cat > "$CASES/script_binfmt.obs" <<'PY'
import os, socket
case = "script_binfmt_misc"
exe = os.readlink("/proc/self/exe")
print(f"CASE={case} CLIENT=BINFMT PID={os.getpid()} EXE={exe} SCRIPT={os.path.abspath(__file__)}", flush=True)
s = socket.create_connection(("192.0.2.1", 18080))
s.sendall(f"OBSIDIAN-IDENTITY/1 case={case} client=BINFMT pid={os.getpid()} script={os.path.abspath(__file__)}\n".encode())
s.recv(256)
print(f"RESULT=SUCCESS case={case}", flush=True)
PY
chmod 0755 "$CASES/script_binfmt.obs"
chown -R root:root "$CASES"

# ---------------------------------------------------------------------------
# Observer and pre-attachment process
# ---------------------------------------------------------------------------
WAITFILE=/tmp/obs-identity-preattach-trigger
rm -f "$WAITFILE"
echo "--- Starting pre-attachment test process before BPF attachment ---"
set +e
runuser -u "$TEST_USER" -- env IDCLIENT_WAIT_FILE="$WAITFILE" \
    "$BIN/X" preattach "$IP" "$PORT" \
    > "$OUT/cases/preattach.out" 2> "$OUT/cases/preattach.err" &
PRE_BG=$!
set -e
for _ in $(seq 1 50); do
    grep -q '^WAITING=' "$OUT/cases/preattach.out" 2>/dev/null && break
    sleep 0.1
done
echo "Pre-attachment client waiting (background pid $PRE_BG)"

echo "--- Starting observation-only BPF observer ---"
OBS_PIDFILE="$OUT/env/observer.pid"
"$BUILD/observer" "$BUILD/identity_tracker.bpf.o" "$BUILD/lsm_probe.bpf.o" \
    "$OUT/events/events.jsonl" "$OUT/env/observer-status.json" \
    "$OUT/env/observer.ready" \
    > "$OUT/env/observer.log" 2>&1 &
OBS_BG=$!
echo "$OBS_BG" > "$OBS_PIDFILE"
ready=0
for _ in $(seq 1 200); do
    if [ -f "$OUT/env/observer.ready" ]; then
        ready=1
        break
    fi
    if ! kill -0 "$OBS_BG" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    echo "FATAL: observer did not become ready" >&2
    cat "$OUT/env/observer.log" >&2 || true
    cat "$OUT/env/observer-status.json" >&2 || true
    exit 1
fi
cat "$OUT/env/observer.log"
cat "$OUT/env/observer-status.json"
python3 -m json.tool "$OUT/env/observer-status.json" >/dev/null ||
    fatal "observer status is not valid JSON"

echo "--- Triggering pre-attachment process connect ---"
touch "$WAITFILE"
set +e
wait "$PRE_BG"
pre_rc=$?
set -e
touch "$WAITFILE"
record_idclient_case "preattach" "$BIN/X" \
    "$OUT/cases/preattach.out" "$OUT/cases/preattach.err" "$pre_rc"
sleep 0.3

# ---------------------------------------------------------------------------
# Core executable identity cases on guest root filesystem
# ---------------------------------------------------------------------------
run_idclient "x_base" "$BIN/X"
run_idclient "y_base" "$BIN/Y"
run_idclient "x_second" "$BIN/X"
run_idclient "copy_X_identical" "$CASES/copy/X_identical_copy"
run_idclient "hardlink_X" "$CASES/hardlink/X_hardlink"
run_idclient "symlink_X" "$CASES/symlink/X_symlink"

mount --bind "$BIN/X" "$CASES/bind/X_bind"
findmnt -no SOURCE,TARGET,FSTYPE "$CASES/bind/X_bind" \
    > "$OUT/cases/bind.mountinfo" 2>&1 || true
run_idclient "bind_X" "$CASES/bind/X_bind"
umount "$CASES/bind/X_bind"

# Rename and in-place modification
cp "$BIN/X" "$CASES/rename/a"
cp "$BIN/X" "$CASES/inplace/bin"
cp "$BIN/X" "$CASES/atomic/target"
chown root:root "$CASES/rename/a" "$CASES/inplace/bin" "$CASES/atomic/target"
chmod 0755 "$CASES/rename/a" "$CASES/inplace/bin" "$CASES/atomic/target"

run_idclient "rename_before" "$CASES/rename/a"
mv "$CASES/rename/a" "$CASES/rename/b"
run_idclient "rename_after" "$CASES/rename/b"

run_idclient "inplace_before" "$CASES/inplace/bin"
{
    echo "before_stat=$(stat -c 'dev=%d(%D) ino=%i size=%s' "$CASES/inplace/bin")"
    echo "before_sha=$(sha256sum "$CASES/inplace/bin" | awk '{print $1}')"
} > "$OUT/cases/inplace-metadata.txt"
printf 'INPLACE-MODIFICATION-MARKER\n' >> "$CASES/inplace/bin"
{
    echo "after_stat=$(stat -c 'dev=%d(%D) ino=%i size=%s' "$CASES/inplace/bin")"
    echo "after_sha=$(sha256sum "$CASES/inplace/bin" | awk '{print $1}')"
} >> "$OUT/cases/inplace-metadata.txt"
run_idclient "inplace_after" "$CASES/inplace/bin"

# Atomic replacement with unrelated content
run_idclient "atomic_before" "$CASES/atomic/target"
{
    echo "before_stat=$(stat -c 'dev=%d(%D) ino=%i size=%s' "$CASES/atomic/target")"
    echo "before_sha=$(sha256sum "$CASES/atomic/target" | awk '{print $1}')"
} > "$OUT/cases/atomic-metadata.txt"
cp "$BIN/Y" "$CASES/atomic/new"
chmod 0755 "$CASES/atomic/new"
mv -f "$CASES/atomic/new" "$CASES/atomic/target"
{
    echo "after_stat=$(stat -c 'dev=%d(%D) ino=%i size=%s' "$CASES/atomic/target")"
    echo "after_sha=$(sha256sum "$CASES/atomic/target" | awk '{print $1}')"
} >> "$OUT/cases/atomic-metadata.txt"
run_idclient "atomic_after" "$CASES/atomic/target"

# OverlayFS
mkdir -p "$OVERLAY_MNT"
chmod 0755 "$OVERLAY_MNT"
if mount -t overlay overlay \
    -o "lowerdir=$CASES/overlay/lower,upperdir=$CASES/overlay/upper,workdir=$CASES/overlay/work" \
    "$OVERLAY_MNT" > "$OUT/cases/overlay-mount.log" 2>&1; then
    chmod 0755 "$OVERLAY_MNT"
    findmnt -no SOURCE,TARGET,FSTYPE "$OVERLAY_MNT" \
        > "$OUT/cases/overlay.mountinfo" 2>&1 || true
    run_idclient "overlay_X" "$OVERLAY_MNT/X"
    umount "$OVERLAY_MNT" || true
else
    echo "OVERLAY_NOT_TESTED: mount failed; see overlay-mount.log" \
        > "$OUT/cases/overlay-NOT-TESTED.txt"
    cat "$OUT/cases/overlay-mount.log" | tee -a "$OUT/cases/overlay-NOT-TESTED.txt"
fi

# ---------------------------------------------------------------------------
# Btrfs collision, snapshots, hardlink/symlink, remount and cache behavior
# ---------------------------------------------------------------------------
run_idclient "btrfs_subvol_X" "$BTRFS_MNT/subvolX/X"
run_idclient "btrfs_subvol_Y" "$BTRFS_MNT/subvolY/Y"
run_idclient "btrfs_snapshot_X" "$BTRFS_MNT/snapX/X"
run_idclient "btrfs_hardlink_X" "$BTRFS_MNT/subvolX/X_hard"
run_idclient "btrfs_symlink_X" "$BTRFS_MNT/subvolY/X_sym"

mount -o remount "$BTRFS_MNT" > "$OUT/btrfs/remount.log" 2>&1 || true
run_idclient "btrfs_remount_X" "$BTRFS_MNT/subvolX/X"
sync
echo 3 > /proc/sys/vm/drop_caches
run_idclient "btrfs_dropcaches_X" "$BTRFS_MNT/subvolX/X"
run_idclient "dropcaches_X" "$BIN/X"

# ---------------------------------------------------------------------------
# fs-verity exploration on Btrfs
# ---------------------------------------------------------------------------
echo "--- fs-verity exploration ---"
mkdir -p "$BTRFS_MNT/verity"
chmod 0755 "$BTRFS_MNT/verity"
cp "$BIN/X" "$BTRFS_MNT/verity/X"
chmod 0755 "$BTRFS_MNT/verity/X"
chown root:root "$BTRFS_MNT/verity/X"
echo "verity_file_sha256_before=$(sha256sum "$BTRFS_MNT/verity/X" | awk '{print $1}')" \
    > "$OUT/fsverity/metadata.txt"
set +e
fsverity enable "$BTRFS_MNT/verity/X" > "$OUT/fsverity/enable.out" 2>&1
enable_rc=$?
set -e
echo "enable_rc=$enable_rc" >> "$OUT/fsverity/metadata.txt"
cat "$OUT/fsverity/enable.out"
if [ "$enable_rc" -eq 0 ]; then
    fsverity measure "$BTRFS_MNT/verity/X" > "$OUT/fsverity/measure.txt" 2>&1 ||
        true
    cat "$OUT/fsverity/measure.txt" >> "$OUT/fsverity/metadata.txt"
    lsattr "$BTRFS_MNT/verity/X" >> "$OUT/fsverity/metadata.txt" 2>&1 || true
    getfattr -d -m - "$BTRFS_MNT/verity/X" > "$OUT/fsverity/xattrs.txt" 2>&1 || true
    set +e
    dd if=/dev/zero of="$BTRFS_MNT/verity/X" bs=1 count=1 conv=notrunc \
        > "$OUT/fsverity/write-attempt.out" 2>&1
    write_rc=$?
    set -e
    echo "write_attempt_rc=$write_rc" >> "$OUT/fsverity/metadata.txt"
    cat "$OUT/fsverity/write-attempt.out" >> "$OUT/fsverity/metadata.txt"
    echo "verity_file_sha256_after=$(sha256sum "$BTRFS_MNT/verity/X" | awk '{print $1}')" \
        >> "$OUT/fsverity/metadata.txt"
    run_idclient "fsverity_X" "$BTRFS_MNT/verity/X"
else
    echo "FSVERITY_NOT_TESTED enable failed" >> "$OUT/fsverity/metadata.txt"
fi

# ---------------------------------------------------------------------------
# Process lifecycle cases
# ---------------------------------------------------------------------------
run_lifecycle fork "lc_fork"
run_lifecycle clone "lc_clone"
run_lifecycle thread "lc_thread"
run_lifecycle failed-exec "lc_failed_exec"
run_lifecycle execve "lc_execve" "$BIN/X"
run_lifecycle execveat "lc_execveat" "$BIN/X"
run_lifecycle fexecve "lc_fexecve" "$BIN/X"
run_lifecycle repeated "lc_repeated" "$BIN/X" "$BIN/Y"
run_lifecycle nonleader-exec "lc_nonleader_exec" "$BIN/X"
run_lifecycle rapid "lc_rapid"

# PID reuse experiment (needs root write to ns_last_pid)
echo "--- PID reuse experiment ---"
set +e
"$BIN/pid_reuse" "$IP" "$PORT" "pidreuse" "$BIN/X" "$BIN/Y" \
    "$TEST_UID" "$TEST_UID" > "$OUT/lifecycle/pid_reuse.out" 2> "$OUT/lifecycle/pid_reuse.err"
pidreuse_rc=$?
set -e
cat "$OUT/lifecycle/pid_reuse.out"
echo "PID_REUSE_RC=$pidreuse_rc" >> "$OUT/lifecycle/pid_reuse.out"

# ---------------------------------------------------------------------------
# PR_SET_MM spoofing attempt (separate Y executable, same unprivileged user)
# ---------------------------------------------------------------------------
echo "--- PR_SET_MM spoofing attempt ---"
set +e
runuser -u "$TEST_USER" -- "$BIN/Yspoof" "$BIN/X" "$IP" "$PORT" \
    > "$OUT/spoof/prctl-as-user.out" 2> "$OUT/spoof/prctl-as-user.err"
spoof_rc=$?
set -e
cat "$OUT/spoof/prctl-as-user.out"
echo "SPOOF_RC=$spoof_rc" >> "$OUT/spoof/prctl-as-user.out"
journalctl -k --no-pager 2>/dev/null | tail -500 > "$OUT/spoof/kernel-journal.txt" || true
dmesg 2>/dev/null | tail -200 > "$OUT/spoof/dmesg.txt" || true
if [ -r /var/log/audit/audit.log ]; then
    grep -iE 'avc|denied|prctl|obsidian|spoof' /var/log/audit/audit.log |
        tail -300 > "$OUT/spoof/audit.log" || true
else
    echo "audit.log not present" > "$OUT/spoof/audit.log"
fi

# ---------------------------------------------------------------------------
# Security boundary cases
# ---------------------------------------------------------------------------
echo "--- Security boundary: LD_PRELOAD ---"
set +e
runuser -u "$TEST_USER" -- env LD_PRELOAD="$LIB/libevil.so" \
    EVIL_IP="$IP" EVIL_PORT="$PORT" EVIL_CASE="ldpreload" \
    "$BIN/X" "ldpreload" "$IP" "$PORT" \
    > "$OUT/security/ldpreload.out" 2> "$OUT/security/ldpreload.err"
ldp_rc=$?
set -e
record_idclient_case "ldpreload" "$BIN/X" \
    "$OUT/security/ldpreload.out" "$OUT/security/ldpreload.err" "$ldp_rc"

echo "--- Security boundary: scripts and interpreters ---"
set +e
runuser -u "$TEST_USER" -- "$CASES/script_python.py" \
    > "$OUT/security/script_python.out" 2> "$OUT/security/script_python.err"
spy_rc=$?
runuser -u "$TEST_USER" -- "$CASES/script_bash.sh" \
    > "$OUT/security/script_bash.out" 2> "$OUT/security/script_bash.err"
sbh_rc=$?
set -e
echo "script_python_rc=$spy_rc" > "$OUT/security/scripts.txt"
cat "$OUT/security/script_python.out" >> "$OUT/security/scripts.txt" 2>/dev/null || true
echo "script_bash_rc=$sbh_rc" >> "$OUT/security/scripts.txt"
cat "$OUT/security/script_bash.out" >> "$OUT/security/scripts.txt" 2>/dev/null || true

echo "--- Security boundary: binfmt_misc ---"
BINFMT_OK=0
{
    echo "binfmt_misc_path_exists=$( [ -d /proc/sys/fs/binfmt_misc ] && echo yes || echo no )"
    if mountpoint -q /proc/sys/fs/binfmt_misc 2>/dev/null; then
        echo "binfmt_misc_mounted=yes"
        BINFMT_OK=1
    elif mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc \
        > "$OUT/security/binfmt-mount.log" 2>&1; then
        echo "binfmt_misc_mounted=yes_after_mount"
        BINFMT_OK=1
    else
        echo "binfmt_misc_mounted=no"
        cat "$OUT/security/binfmt-mount.log" 2>/dev/null || true
    fi
} > "$OUT/security/binfmt-status.txt"
if [ "$BINFMT_OK" -eq 1 ]; then
    set +e
    echo ':obs_py:E::obs::/usr/bin/python3:' > /proc/sys/fs/binfmt_misc/register \
        2> "$OUT/security/binfmt-register.err"
    reg_rc=$?
    set -e
    echo "register_rc=$reg_rc" >> "$OUT/security/binfmt-status.txt"
    if [ "$reg_rc" -eq 0 ]; then
        set +e
        runuser -u "$TEST_USER" -- "$CASES/script_binfmt.obs" \
            > "$OUT/security/script_binfmt.out" 2> "$OUT/security/script_binfmt.err"
        binfmt_rc=$?
        set -e
        echo "script_binfmt_rc=$binfmt_rc" >> "$OUT/security/binfmt-status.txt"
        cat "$OUT/security/script_binfmt.out" >> "$OUT/security/binfmt-status.txt" 2>/dev/null || true
        printf -- '-1\n' > /proc/sys/fs/binfmt_misc/obs_py 2>/dev/null || true
    else
        echo "BINFMT_NOT_TESTED registration failed" >> "$OUT/security/binfmt-status.txt"
        cat "$OUT/security/binfmt-register.err" >> "$OUT/security/binfmt-status.txt" 2>/dev/null || true
    fi
else
    echo "BINFMT_NOT_TESTED unavailable" >> "$OUT/security/binfmt-status.txt"
fi
cat "$OUT/security/binfmt-status.txt"

echo "--- Security boundary: same-user ptrace ---"
set +e
runuser -u "$TEST_USER" -- "$BIN/ptrace_test" \
    > "$OUT/security/ptrace.out" 2> "$OUT/security/ptrace.err"
ptrace_rc=$?
set -e
cat "$OUT/security/ptrace.out"
echo "PTRACE_TEST_RC=$ptrace_rc" >> "$OUT/security/ptrace.out"

echo "--- Security boundary: passed connected socket ---"
rm -f /tmp/obs-sockpass.sock
runuser -u "$TEST_USER" -- "$BIN/sock_receiver" /tmp/obs-sockpass.sock "sockpass" \
    > "$OUT/security/sock_receiver.out" 2> "$OUT/security/sock_receiver.err" &
RECV_BG=$!
for _ in $(seq 1 50); do
    grep -q 'SOCK_RECEIVER_READY' "$OUT/security/sock_receiver.out" 2>/dev/null && break
    sleep 0.1
done
set +e
runuser -u "$TEST_USER" -- "$BIN/sock_sender" "$IP" "$PORT" \
    /tmp/obs-sockpass.sock "sockpass" \
    > "$OUT/security/sock_sender.out" 2> "$OUT/security/sock_sender.err"
sender_rc=$?
wait "$RECV_BG"
recv_rc=$?
set -e
cat "$OUT/security/sock_sender.out"
cat "$OUT/security/sock_receiver.out"
echo "sock_sender_rc=$sender_rc sock_receiver_rc=$recv_rc" \
    > "$OUT/security/sockpass-status.txt"
rm -f /tmp/obs-sockpass.sock

echo "--- Security boundary: Flatpak/containers availability ---"
{
    echo "flatpak=$(command -v flatpak || echo not-installed)"
    echo "podman=$(command -v podman || echo not-installed)"
    echo "docker=$(command -v docker || echo not-installed)"
    echo "binfmt_misc=$(cat "$OUT/security/binfmt-status.txt" | head -2 | tr '\n' ' ')"
} > "$OUT/security/containers.txt"
cat "$OUT/security/containers.txt"

echo "--- Security boundary: SELinux AVC denials ---"
{
    echo "selinux_enforce_start=$(cat /sys/fs/selinux/enforce)"
    echo "getenforce=$(getenforce 2>/dev/null || echo unavailable)"
    echo "--- journalctl kernel avc ---"
    journalctl -k --no-pager 2>/dev/null | grep -iE 'avc:.*denied' | tail -100 || true
    if [ -r /var/log/audit/audit.log ]; then
        echo "--- audit.log avc ---"
        grep -iE 'avc:.*denied' /var/log/audit/audit.log | tail -100 || true
    fi
} > "$OUT/security/selinux-avc.txt"
cat "$OUT/security/selinux-avc.txt"

# ---------------------------------------------------------------------------
# Performance micro-probe with observer attached
# ---------------------------------------------------------------------------
echo "--- Performance micro-probe with observer attached ---"
set +e
timeout 90 runuser -u "$TEST_USER" -- "$BIN/bench" connect "$IP" "$PORT" 200 /bin/true \
    > "$OUT/perf/connect-attached.txt" 2>&1
echo "connect_attached_rc=$?" >> "$OUT/perf/connect-attached.txt"
timeout 90 runuser -u "$TEST_USER" -- "$BIN/bench" exec "$IP" "$PORT" 100 /bin/true \
    > "$OUT/perf/exec-attached.txt" 2>&1
echo "exec_attached_rc=$?" >> "$OUT/perf/exec-attached.txt"
set -e
cat "$OUT/perf/connect-attached.txt"
cat "$OUT/perf/exec-attached.txt"

# ---------------------------------------------------------------------------
# Stop observer, then run detached micro-probe for comparison
# ---------------------------------------------------------------------------
echo "--- Stopping observer ---"
kill -TERM "$OBS_BG" 2>/dev/null || true
set +e
wait "$OBS_BG"
obs_rc=$?
set -e
echo "OBSERVER_EXIT_RC=$obs_rc"
cat "$OUT/env/observer.log"
sleep 0.5

echo "--- Performance micro-probe with observer detached ---"
set +e
timeout 90 runuser -u "$TEST_USER" -- "$BIN/bench" connect "$IP" "$PORT" 200 /bin/true \
    > "$OUT/perf/connect-detached.txt" 2>&1
timeout 90 runuser -u "$TEST_USER" -- "$BIN/bench" exec "$IP" "$PORT" 100 /bin/true \
    > "$OUT/perf/exec-detached.txt" 2>&1
set -e
cat "$OUT/perf/connect-detached.txt"
cat "$OUT/perf/exec-detached.txt"

# ---------------------------------------------------------------------------
# Final checks and cleanup
# ---------------------------------------------------------------------------
echo "--- Final state ---"
{
    echo "selinux_enforce_end=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo unavailable)"
    echo "getenforce_end=$(getenforce 2>/dev/null || echo unavailable)"
    echo "uname_end=$(uname -r)"
    echo "observer_status_json:"
    cat "$OUT/env/observer-status.json"
} > "$OUT/env/final-state.txt"
cat "$OUT/env/final-state.txt"
if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)" != "1" ]; then
    fatal "SELinux is not Enforcing at end of pass"
fi

# Event count sanity (observing kernel events is mandatory).
EVENT_LINES="$(wc -l < "$OUT/events/events.jsonl" 2>/dev/null || echo 0)"
echo "EVENT_LINES=$EVENT_LINES"
if [ "$EVENT_LINES" -lt 10 ]; then
    fatal "too few BPF events recorded ($EVENT_LINES)"
fi

umount "$OVERLAY_MNT" 2>/dev/null || true
umount "$BTRFS_MNT" 2>/dev/null || true
echo "PASS_COMPLETE=$PASS kernel=$(uname -r) events=$EVENT_LINES"
