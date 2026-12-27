#!/usr/bin/env bash
# Build the helper/program-type compatibility matrix inside the Fedora guest.
# Each (program type, helper) pair compiles and loads as a separate object so
# the verifier result is attributable to one helper.
set -uo pipefail
REPO="${1:?usage: helper-matrix.sh <repo-root> <build-dir> <out-dir>}"
BUILD="${2:?build dir required}"
OUT="${3:?output dir required}"
SRC="$REPO/spikes/identity"
mkdir -p "$OUT/verifier" "$OUT/objects"
RESULT="$OUT/helper-matrix.tsv"
printf 'program_type\thelper\tcompile\tload\tverifier_result\treturn_code\tdetail\n' > "$RESULT"

BPF_CFLAGS=(
    -g -O2 -target bpf -D__TARGET_ARCH_x86
    -I"$BUILD" -I"$SRC/bpf"
    -I/usr/include -I/usr/include/x86_64-linux-gnu
)

TYPES=(
    "0:raw_tracepoint/sched_process_exec"
    "1:tracepoint/sched_process_fork"
    "2:cgroup/connect4"
    "3:lsm/bprm_check_security"
    "4:lsm.s/bprm_check_security"
)
HELPERS=(
    "1:get_current_task_btf"
    "2:task_storage_get"
    "3:inode_storage_get"
    "4:map_lookup_elem"
    "5:probe_read_kernel"
    "6:ringbuf_output"
    "7:ringbuf_reserve_submit"
    "8:get_current_pid_tgid"
    "9:get_current_comm"
)

echo "=== Helper availability matrix kernel=$(uname -r) ==="
for tent in "${TYPES[@]}"; do
    pkind="${tent%%:*}"
    tname="${tent#*:}"
    for hent in "${HELPERS[@]}"; do
        hkind="${hent%%:*}"
        hname="${hent#*:}"
        obj="$OUT/objects/probe_${pkind}_${hkind}.bpf.o"
        clog="$OUT/verifier/${pkind}_${hkind}.compile.log"
        lout="$OUT/verifier/${pkind}_${hkind}.load.out"
        lerr="$OUT/verifier/${pkind}_${hkind}.load.err"
        clang "${BPF_CFLAGS[@]}" -DPROG_KIND="$pkind" -DHELPER_KIND="$hkind" \
            -c "$SRC/bpf/helper_probe.bpf.c" -o "$obj" > "$clog" 2>&1
        crc=$?
        if [ "$crc" -ne 0 ]; then
            detail="$(tr '\t\n' '  ' < "$clog" | cut -c1-300)"
            printf '%s\t%s\tCOMPILE_FAIL\tNOT_TESTED\tNOT_TESTED\t%s\t%s\n' \
                "$tname" "$hname" "$crc" "$detail" >> "$RESULT"
            rm -f "$obj"
            continue
        fi
        echo "--- $tname + $hname ---"
        "$BUILD/probe_load" "$obj" > "$lout" 2> "$lerr"
        lrc=$?
        if [ "$lrc" -eq 0 ] && grep -q '^LOAD_OK' "$lout"; then
            printf '%s\t%s\tOK\tLOAD_OK\tACCEPTED\t0\t%s\n' \
                "$tname" "$hname" "$(tr '\t\n' '  ' < "$lout" | cut -c1-200)" \
                >> "$RESULT"
        else
            detail="$(tr '\t\n' '  ' < "$lout" "$lerr" 2>/dev/null | cut -c1-500)"
            printf '%s\t%s\tOK\tLOAD_FAIL\tREJECTED\t%s\t%s\n' \
                "$tname" "$hname" "$lrc" "$detail" >> "$RESULT"
        fi
        rm -f "$obj"
    done
done
echo "--- Matrix result ---"
cat "$RESULT"
echo "HELPER_MATRIX_OK"
