#!/usr/bin/env bash
set -Eeuo pipefail
PASS="${1:?usage: guest-run-bpf-lsm.sh <pass> <build-dir>}"
BUILD="${2:?build dir required}"
IP=192.0.2.1
PORT=18080
OUT="/var/tmp/obs-lsm/out/$PASS"
BIN="$BUILD"
REPO="/opt/obsidian-lsm-enforcement/repo"
SCRIPTS="$REPO/spikes/bpf-lsm/scripts"
CGROUP="/sys/fs/cgroup/obsidian-lsm-spike-test"
PIN="/sys/fs/bpf/obsidian-lsm-spike/v1"
rm -rf "$OUT"; mkdir -p "$OUT"/{env,tests,perf}
exec > >(tee "$OUT/run.log") 2>&1
echo "=== BPF LSM pass: $PASS kernel=$(uname -r) ==="

cleanup() { bash "$SCRIPTS/cleanup-bpf-lsm.sh" >/dev/null 2>&1 || true; }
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

# LSM availability check
echo "=== LSM availability ==="
cat /sys/kernel/security/lsm | tee "$OUT/env/lsm.txt"
if ! grep -qw bpf /sys/kernel/security/lsm; then
    echo "FATAL: bpf LSM not enabled" >&2
    exit 90
fi

mkdir -p "$CGROUP"
echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
mkdir -p /opt/obsidian-test/bin
install -m 0755 "$BIN/X" /opt/obsidian-test/bin/X
install -m 0755 "$BIN/Y" /opt/obsidian-test/bin/Y
id obsidian-test 2>/dev/null || useradd -u 1501 -m obsidian-test
chown root:root /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y
chmod 0755 /opt/obsidian-test/bin/X /opt/obsidian-test/bin/Y

echo "=== TEST A: control (LSM disabled) ==="
mkdir -p "$OUT/tests/A"
run_client X "$OUT/tests/A" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/A" >/dev/null 2>&1 || true
echo "A: X exit=$(cat $OUT/tests/A/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/A/Y.exit 2>/dev/null)"

echo "--- Load LSM controller ---"
"$BIN/bpf_lsm_loader" run >"$OUT/env/loader.log" 2>&1 &
LOADER_PID=$!
echo "$LOADER_PID" > "$OUT/env/loader.pid"
sleep 3
bpftool prog show > "$OUT/env/progs.txt" 2>&1 || true
ls -l "$PIN" > "$OUT/env/pins.txt" 2>&1 || true

echo "=== TEST B: default deny ==="
mkdir -p "$OUT/tests/B"
run_client X "$OUT/tests/B" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/B" >/dev/null 2>&1 || true
echo "B: X exit=$(cat $OUT/tests/B/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/B/Y.exit 2>/dev/null)"

echo "=== TEST C: approve X ==="
runuser -u obsidian-test -- /opt/obsidian-test/bin/X "$IP" "$PORT" >/dev/null 2>&1 || true
sleep 1
"$BIN/bpf_lsm_loader" approve X 0 1
mkdir -p "$OUT/tests/C"
run_client X "$OUT/tests/C" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/C" >/dev/null 2>&1 || true
echo "C: X exit=$(cat $OUT/tests/C/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/C/Y.exit 2>/dev/null)"

echo "=== TEST D: forked child ==="
mkdir -p "$OUT/tests/D"
run_client X "$OUT/tests/D" --fork >/dev/null 2>&1 || true
echo "D: forked X exit=$(cat $OUT/tests/D/X.exit 2>/dev/null)"

echo "=== TEST E: SCM_RIGHTS transfer (Y receives X socket) ==="
mkdir -p "$OUT/tests/E"
cat > /tmp/scm_rights.c <<'SCM'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
int main(){
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a; memset(&a,0,sizeof(a));
    a.sin_family=AF_INET; a.sin_port=htons(18080);
    inet_pton(AF_INET,"192.0.2.1",&a.sin_addr);
    if (connect(s,(struct sockaddr*)&a,sizeof(a))!=0){ perror("connect"); return 2; }
    int us = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un ua; memset(&ua,0,sizeof(ua)); ua.sun_family=AF_UNIX;
    strcpy(ua.sun_path,"/tmp/scm.sock"); unlink(ua.sun_path);
    bind(us,(struct sockaddr*)&ua,sizeof(ua)); listen(us,1);
    int c = accept(us,NULL,NULL);
    char buf[CMSG_SPACE(sizeof(int))];
    struct msghdr m={0}; struct iovec io; char d='x'; io.iov_base=&d; io.iov_len=1; m.msg_iov=&io; m.msg_iovlen=1;
    m.msg_control=buf; m.msg_controllen=sizeof(buf);
    struct cmsghdr *cm=CMSG_FIRSTHDR(&m); cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm),&s,sizeof(int));
    sendmsg(c,&m,0);
    close(s); close(c); close(us); unlink(ua.sun_path);
    printf("PASSED_FD\n");
    return 0;
}
SCM
gcc /tmp/scm_rights.c -o /tmp/scm_sender
cat > /tmp/scm_recv.c <<'SCMR'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
int main(){
    int us = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un ua; memset(&ua,0,sizeof(ua)); ua.sun_family=AF_UNIX;
    strcpy(ua.sun_path,"/tmp/scm.sock");
    connect(us,(struct sockaddr*)&ua,sizeof(ua));
    char buf[CMSG_SPACE(sizeof(int))]; struct msghdr m={0}; struct iovec io; char d; io.iov_base=&d; io.iov_len=1; m.msg_iov=&io; m.msg_iovlen=1;
    m.msg_control=buf; m.msg_controllen=sizeof(buf);
    recvmsg(us,&m,0);
    struct cmsghdr *cm=CMSG_FIRSTHDR(&m);
    int fd=*(int*)CMSG_DATA(cm);
    char w[]="hello";
    if (write(fd,w,5)<0){ perror("write"); printf("Y_WRITE_DENIED\n"); return 1; }
    printf("Y_WRITE_ALLOWED\n");
    return 0;
}
SCMR
gcc /tmp/scm_recv.c -o /tmp/scm_recv
# run sender as X (approved) in background, then receiver as Y
runuser -u obsidian-test -- /tmp/scm_sender >/tmp/scm_sender.out 2>&1 &
SP=$!
sleep 1
runuser -u obsidian-test -- /tmp/scm_recv >"$OUT/tests/E/Y.out" 2>&1 || true
wait $SP 2>/dev/null || true
cat "$OUT/tests/E/Y.out"

echo "=== TEST F: revoke X during active connection ==="
"$BIN/bpf_lsm_loader" revoke X
mkdir -p "$OUT/tests/F"
run_client X "$OUT/tests/F" >/dev/null 2>&1 || true
echo "F: X exit=$(cat $OUT/tests/F/X.exit 2>/dev/null)"

echo "=== TEST G: detach LSM (remove link pin) ==="
rm -f "$PIN/link_handle_socket_sendmsg" 2>/dev/null || true
mkdir -p "$OUT/tests/G"
run_client X "$OUT/tests/G" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/G" >/dev/null 2>&1 || true
echo "G: X exit=$(cat $OUT/tests/G/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/G/Y.exit 2>/dev/null)"

echo "=== TEST H: kill daemon during approved traffic ==="
mkdir -p "$OUT/tests/H"
# Re-approve X with a fresh identity record.
runuser -u obsidian-test -- /opt/obsidian-test/bin/X "$IP" "$PORT" >/dev/null 2>&1 || true
sleep 1
"$BIN/bpf_lsm_loader" approve X 0 1 >/dev/null 2>&1 || true
if [ -f "$OUT/env/loader.pid" ]; then
    kill "$(cat "$OUT/env/loader.pid")" 2>/dev/null || true
    wait "$(cat "$OUT/env/loader.pid")" 2>/dev/null || true
fi
run_client X "$OUT/tests/H" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/H" >/dev/null 2>&1 || true
echo "H: X exit=$(cat $OUT/tests/H/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/H/Y.exit 2>/dev/null)"

echo "=== TEST I: proper detach with bpftool ==="
mkdir -p "$OUT/tests/I"
for f in "$PIN"/link_handle_socket_connect "$PIN"/link_handle_socket_sendmsg; do
    if [ -e "$f" ]; then bpftool link detach pinned "$f" 2>/dev/null || true; fi
done
bash "$SCRIPTS/cleanup-bpf-lsm.sh" >/dev/null 2>&1 || true
run_client X "$OUT/tests/I" >/dev/null 2>&1 || true
run_client Y "$OUT/tests/I" >/dev/null 2>&1 || true
echo "I: X exit=$(cat $OUT/tests/I/X.exit 2>/dev/null) Y exit=$(cat $OUT/tests/I/Y.exit 2>/dev/null)"

echo "=== TEST J: expiry ==="
mkdir -p "$OUT/tests/J"
# Reload controller.
bash "$SCRIPTS/cleanup-bpf-lsm.sh" >/dev/null 2>&1 || true
"$BIN/bpf_lsm_loader" run >"$OUT/env/loader2.log" 2>&1 &
echo $! > "$OUT/env/loader2.pid"
sleep 3
runuser -u obsidian-test -- /opt/obsidian-test/bin/X "$IP" "$PORT" >/dev/null 2>&1 || true
sleep 1
"$BIN/bpf_lsm_loader" approve X 1 1
sleep 2
run_client X "$OUT/tests/J" >/dev/null 2>&1 || true
echo "J: X exit=$(cat $OUT/tests/J/X.exit 2>/dev/null)"
if [ -f "$OUT/env/loader2.pid" ]; then
    kill "$(cat "$OUT/env/loader2.pid")" 2>/dev/null || true
    wait "$(cat "$OUT/env/loader2.pid")" 2>/dev/null || true
fi

echo "=== TEST K: forced policy update failures ==="
mkdir -p "$OUT/tests/K"
"$BIN/bpf_lsm_loader" approve NOPE 0 1 >/dev/null 2>&1 && echo "K: unexpected approve success" || echo "K: approve unknown failed as expected"
echo "K done"

echo "=== TEST L/M: write and UDP paths ==="
mkdir -p "$OUT/tests/LM"
bash "$SCRIPTS/cleanup-bpf-lsm.sh" >/dev/null 2>&1 || true
"$BIN/bpf_lsm_loader" run >"$OUT/env/loader3.log" 2>&1 &
echo $! > "$OUT/env/loader3.pid"
sleep 3
runuser -u obsidian-test -- /opt/obsidian-test/bin/X "$IP" "$PORT" >/dev/null 2>&1 || true
sleep 1
"$BIN/bpf_lsm_loader" approve X 0 1
mkdir -p "$OUT/tests/LM/X" "$OUT/tests/LM/Y"
run_client X "$OUT/tests/LM/X" --send >/dev/null 2>&1 || true
run_client Y "$OUT/tests/LM/Y" --send >/dev/null 2>&1 || true
echo "L/M: X=$(cat $OUT/tests/LM/X/X.stdout 2>/dev/null) Y=$(cat $OUT/tests/LM/Y/Y.stdout 2>/dev/null)"
if [ -f "$OUT/env/loader3.pid" ]; then
    kill "$(cat "$OUT/env/loader3.pid")" 2>/dev/null || true
    wait "$(cat "$OUT/env/loader3.pid")" 2>/dev/null || true
fi

cp /sys/kernel/debug/tracing/trace "$OUT/env/trace.log" 2>/dev/null || true
echo "=== Cleanup ==="
bash "$SCRIPTS/cleanup-bpf-lsm.sh" 2>/dev/null || true
echo "DONE"
