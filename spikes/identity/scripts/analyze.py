#!/usr/bin/env python3
"""Analyze one identity experiment pass from raw guest artifacts.

Reads BPF JSONL events, case stdout/err, Btrfs metadata, spoofing output,
lifecycle output, helper matrix and security logs. Produces a case table and
summary files. It never invents missing evidence.
"""
import json
import os
import re
import sys
from collections import defaultdict

FLAG_NAMES = {
    "ID_F_BPRM_PRESENT": 1 << 0,
    "ID_F_MM_PRESENT": 1 << 1,
    "ID_F_STORED_MAP": 1 << 2,
    "ID_F_BPRM_MATCH_MM": 1 << 3,
    "ID_F_STORED_MATCH_MM": 1 << 4,
    "ID_F_TASK_STORAGE": 1 << 5,
    "ID_F_PID_ONLY": 1 << 6,
    "ID_F_PID_ONLY_MATCH_MM": 1 << 7,
    "ID_F_INODE_STORAGE": 1 << 8,
    "ID_F_INODE_EXISTING": 1 << 9,
    "ID_F_LSM": 1 << 11,
    "ID_F_BPRM_MATCH_STORED": 1 << 12,
    "ID_F_TASK_STORAGE_MATCH_MM": 1 << 13,
    "ID_F_SUBVOL_PRESENT": 1 << 14,
}


def ident_key(ident):
    if not ident:
        return None
    return (
        ident.get("dev"),
        ident.get("ino"),
        ident.get("subvol_id"),
        ident.get("generation"),
        ident.get("uuid"),
    )


def ident_short(ident):
    if not ident:
        return "none"
    return (
        f"dev={ident.get('dev')} (0x{int(ident.get('dev', 0)):x}) "
        f"ino={ident.get('ino')} subvol={ident.get('subvol_id')} "
        f"gen={ident.get('generation')} "
        f"uuid={ident.get('uuid', '')[:16]}..."
    )


def parse_tsv(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, errors="replace") as f:
        header = f.readline().rstrip("\n").split("\t")
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < len(header):
                parts += [""] * (len(header) - len(parts))
            rows.append(dict(zip(header, parts)))
    return rows


def parse_pid_outputs(pass_dir):
    """Extract case -> pid mapping from stdout files generated in the guest."""
    mapping = {}
    patterns = [
        re.compile(r"^CASE=(\S+)\s+.*?PID=([0-9]+)\s+.*?EXE=(.*)$"),
        re.compile(r"^CONNECT_OK case=(\S+) pid=([0-9]+) exe=(\S+)$"),
        re.compile(r"^SOCK_SENDER pid=([0-9]+) case=(\S+) exe=(\S+)$"),
        re.compile(r"^SOCK_RECEIVER_READY pid=([0-9]+) case=(\S+) exe=(\S+)$"),
        re.compile(r"^LIFECYCLE_START mode=(\S+) pid=([0-9]+)$"),
        re.compile(r"^SPOOF_CONNECT_DONE case=(\S+) pid=([0-9]+) exe=(\S+)$"),
    ]
    paths = []
    for sub in ("cases", "lifecycle", "security", "spoof"):
        d = os.path.join(pass_dir, sub)
        if os.path.isdir(d):
            for name in sorted(os.listdir(d)):
                if name.endswith((".out", ".txt", ".err")) or name.endswith(".log"):
                    paths.append(os.path.join(d, name))
    for p in paths:
        try:
            with open(p, errors="replace") as f:
                for line in f:
                    line = line.strip()
                    m = patterns[0].match(line)
                    if m:
                        mapping[m.group(1)] = {
                            "pid": int(m.group(2)),
                            "exe": m.group(3),
                            "source": os.path.relpath(p, pass_dir),
                        }
                        continue
                    m = patterns[1].match(line)
                    if m:
                        mapping[m.group(1)] = {
                            "pid": int(m.group(2)),
                            "exe": m.group(3),
                            "source": os.path.relpath(p, pass_dir),
                        }
                        continue
                    m = patterns[2].match(line)
                    if m:
                        mapping[m.group(2)] = {
                            "pid": int(m.group(1)),
                            "exe": m.group(3),
                            "source": os.path.relpath(p, pass_dir),
                        }
                        continue
                    m = patterns[3].match(line)
                    if m:
                        mapping[m.group(2)] = {
                            "pid": int(m.group(1)),
                            "exe": m.group(3),
                            "source": os.path.relpath(p, pass_dir),
                        }
                        continue
                    m = patterns[4].match(line)
                    if m:
                        mapping[f"_lifecycle_{m.group(1)}"] = {
                            "pid": int(m.group(2)),
                            "exe": "lifecycle",
                            "source": os.path.relpath(p, pass_dir),
                        }
                        continue
                    m = patterns[5].match(line)
                    if m:
                        mapping[m.group(1)] = {
                            "pid": int(m.group(2)),
                            "exe": m.group(3),
                            "source": os.path.relpath(p, pass_dir),
                        }
        except OSError:
            continue
    return mapping


def read_events(pass_dir):
    p = os.path.join(pass_dir, "events", "events.jsonl")
    events = []
    if not os.path.exists(p):
        return events
    with open(p, errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def artifact_text(pass_dir, rel):
    p = os.path.join(pass_dir, rel)
    if not os.path.exists(p):
        return ""
    with open(p, errors="replace") as f:
        return f.read()


def main():
    if len(sys.argv) != 2:
        print("usage: analyze.py <pass-artifact-dir>", file=sys.stderr)
        return 2
    d = sys.argv[1]
    events = read_events(d)
    index = parse_tsv(os.path.join(d, "cases", "index.tsv"))
    pids = parse_pid_outputs(d)
    obs_status_path = os.path.join(d, "env", "observer-status.json")
    try:
        with open(obs_status_path) as f:
            obs_status = json.load(f)
    except Exception as e:
        obs_status = {"error": str(e)}

    by_pid = defaultdict(list)
    for ev in events:
        by_pid[ev.get("pid")].append(ev)
    lsm_events = [e for e in events if e.get("origin") == "lsm"]

    # Build per-case observation rows.
    case_rows = []
    for row in index:
        cid = row["case_id"]
        pid_info = pids.get(cid)
        pid = pid_info["pid"] if pid_info else None
        if pid is None and row.get("pid", "NA").isdigit():
            pid = int(row["pid"])
        evs = [e for e in by_pid.get(pid, [])] if pid else []
        # Exec event with bprm/mm identity for this pid
        exec_evs = [e for e in evs if e.get("type") == "exec"]
        conn_evs = [e for e in evs if e.get("type") == "connect"]
        exec_ev = exec_evs[-1] if exec_evs else None
        # Connect event to the test peer port 18080 and peer IP.
        target_conns = [
            e for e in conn_evs
            if e.get("dst_port") == 18080 and e.get("dst_addr") == "192.0.2.1"
        ]
        conn_ev = target_conns[-1] if target_conns else (
            conn_evs[-1] if conn_evs else None
        )
        bprm = exec_ev.get("bprm") if exec_ev else None
        mm_exec = exec_ev.get("mm") if exec_ev else None
        mm_conn = conn_ev.get("mm") if conn_ev else None
        stored = conn_ev.get("stored") if conn_ev else None
        task_stored = conn_ev.get("task_stored") if conn_ev else None
        pid_only = conn_ev.get("pid_only") if conn_ev else None
        lsm_evs = [e for e in lsm_events if e.get("pid") == pid]
        lsm_ev = None
        if mm_exec:
            matching = [e for e in lsm_evs
                        if e.get("bprm") and ident_key(e.get("bprm")) == ident_key(mm_exec)]
            if matching:
                lsm_ev = matching[-1]
        if lsm_ev is None and lsm_evs:
            lsm_ev = lsm_evs[-1]
        keys = {
            "dev+ino": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}",
            "dev+ino+gen": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}:{mm_conn.get('generation') if mm_conn else None}",
            "dev+subvol+ino": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('subvol_id') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}",
            "uuid+subvol+ino+gen": f"{mm_conn.get('uuid') if mm_conn else None}:{mm_conn.get('subvol_id') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}:{mm_conn.get('generation') if mm_conn else None}",
        }
        case_rows.append({
            "case_id": cid,
            "path": row.get("path"),
            "pid": pid,
            "rc": row.get("rc"),
            "proc_exe": row.get("proc_exe"),
            "sha256": row.get("sha256"),
            "userspace_stat": row.get("userspace_stat"),
            "exec_observed": bool(exec_ev),
            "exec_bprm": bprm,
            "exec_mm": mm_exec,
            "connect_observed": bool(conn_ev),
            "connect_mm": mm_conn,
            "connect_stored": stored,
            "connect_task_stored": task_stored,
            "connect_pid_only": pid_only,
            "bprm_match_mm": bool(exec_ev and (exec_ev.get("bprm_match_mm"))),
            "stored_match_mm": bool(conn_ev and (conn_ev.get("stored_match_mm"))),
            "task_storage_match_mm": bool(conn_ev and conn_ev.get("task_storage") and
                                         conn_ev.get("task_storage_match_mm")),
            "pid_only_match_mm": bool(conn_ev and (conn_ev.get("pid_only_match_mm"))),
            "lsm_bprm": lsm_ev.get("bprm") if lsm_ev else None,
            "lsm_bprm_match_exec": bool(lsm_ev and mm_exec and
                                        ident_key(lsm_ev.get("bprm")) == ident_key(mm_exec)),
            "flags": (conn_ev.get("flags") if conn_ev else None),
            "candidate_keys": keys,
            "storage": {
                "task_storage_flag": bool(exec_ev and exec_ev.get("task_storage")),
                "connect_task_storage_flag": bool(conn_ev and conn_ev.get("task_storage")),
                "stored_map_flag": bool(conn_ev and conn_ev.get("stored_map")),
                "inode_storage_flag": bool(lsm_ev and lsm_ev.get("inode_storage")),
                "inode_existing": bool(lsm_ev and lsm_ev.get("inode_existing")),
                "inode_count_before": lsm_ev.get("extra") if lsm_ev else None,
            },
        })

    # Add pid-mapped lifecycle/security cases that are not in index.tsv.
    seen_cases = {r["case_id"] for r in case_rows}
    for cid, info in sorted(pids.items()):
        if cid.startswith("_") or cid in seen_cases:
            continue
        pid = info["pid"]
        evs = by_pid.get(pid, [])
        exec_evs = [e for e in evs if e.get("type") == "exec"]
        conn_evs = [e for e in evs if e.get("type") == "connect"]
        target_conns = [
            e for e in conn_evs
            if e.get("dst_port") == 18080 and e.get("dst_addr") == "192.0.2.1"
        ]
        conn_ev = target_conns[-1] if target_conns else (conn_evs[-1] if conn_evs else None)
        exec_ev = exec_evs[-1] if exec_evs else None
        mm_conn = conn_ev.get("mm") if conn_ev else None
        mm_exec = exec_ev.get("mm") if exec_ev else None
        lsm_evs = [e for e in lsm_events if e.get("pid") == pid]
        lsm_ev = None
        if mm_exec:
            matching = [e for e in lsm_evs
                        if e.get("bprm") and ident_key(e.get("bprm")) == ident_key(mm_exec)]
            if matching:
                lsm_ev = matching[-1]
        if lsm_ev is None and lsm_evs:
            lsm_ev = lsm_evs[-1]
        keys = {
            "dev+ino": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}",
            "dev+ino+gen": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}:{mm_conn.get('generation') if mm_conn else None}",
            "dev+subvol+ino": f"{mm_conn.get('dev') if mm_conn else None}:{mm_conn.get('subvol_id') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}",
            "uuid+subvol+ino+gen": f"{mm_conn.get('uuid') if mm_conn else None}:{mm_conn.get('subvol_id') if mm_conn else None}:{mm_conn.get('ino') if mm_conn else None}:{mm_conn.get('generation') if mm_conn else None}",
        }
        case_rows.append({
            "case_id": cid,
            "path": info.get("exe"),
            "pid": pid,
            "rc": "see-log",
            "proc_exe": info.get("exe"),
            "sha256": "see-log",
            "userspace_stat": "see-log",
            "exec_observed": bool(exec_ev),
            "exec_bprm": exec_ev.get("bprm") if exec_ev else None,
            "exec_mm": mm_exec,
            "connect_observed": bool(conn_ev),
            "connect_mm": mm_conn,
            "connect_stored": conn_ev.get("stored") if conn_ev else None,
            "connect_task_stored": conn_ev.get("task_stored") if conn_ev else None,
            "connect_pid_only": conn_ev.get("pid_only") if conn_ev else None,
            "bprm_match_mm": bool(exec_ev and exec_ev.get("bprm_match_mm")),
            "stored_match_mm": bool(conn_ev and conn_ev.get("stored_match_mm")),
            "task_storage_match_mm": bool(conn_ev and conn_ev.get("task_storage") and
                                         conn_ev.get("task_storage_match_mm")),
            "pid_only_match_mm": bool(conn_ev and conn_ev.get("pid_only_match_mm")),
            "lsm_bprm": lsm_ev.get("bprm") if lsm_ev else None,
            "lsm_bprm_match_exec": bool(lsm_ev and mm_exec and
                                        ident_key(lsm_ev.get("bprm")) == ident_key(mm_exec)),
            "flags": conn_ev.get("flags") if conn_ev else None,
            "candidate_keys": keys,
            "storage": {
                "task_storage_flag": bool(exec_ev and exec_ev.get("task_storage")),
                "connect_task_storage_flag": bool(conn_ev and conn_ev.get("task_storage")),
                "stored_map_flag": bool(conn_ev and conn_ev.get("stored_map")),
                "inode_storage_flag": bool(lsm_ev and lsm_ev.get("inode_storage")),
                "inode_existing": bool(lsm_ev and lsm_ev.get("inode_existing")),
                "inode_count_before": lsm_ev.get("extra") if lsm_ev else None,
            },
        })

    # X/Y distinction assertions based on observed kernel events.
    def find_row(cid):
        for r in case_rows:
            if r["case_id"] == cid:
                return r
        return None

    checks = []
    x = find_row("x_base")
    y = find_row("y_base")
    if x and y and x["connect_mm"] and y["connect_mm"]:
        checks.append({
            "check": "X and Y distinguished at connect (dev+ino+gen)",
            "expected": "different",
            "observed": "different" if ident_key(x["connect_mm"]) != ident_key(y["connect_mm"]) else "same",
            "pass": ident_key(x["connect_mm"]) != ident_key(y["connect_mm"]),
        })
    else:
        checks.append({"check": "X and Y distinguished at connect", "pass": False,
                       "observed": "missing event evidence"})

    copy = find_row("copy_X_identical")
    if x and copy and x["connect_mm"] and copy["connect_mm"]:
        checks.append({
            "check": "byte-identical copy of X distinguished from X",
            "expected": "different inode identity",
            "observed": "different" if ident_key(x["connect_mm"]) != ident_key(copy["connect_mm"]) else "same",
            "pass": ident_key(x["connect_mm"]) != ident_key(copy["connect_mm"]),
        })
    else:
        checks.append({"check": "byte-identical copy distinguished", "pass": False,
                       "observed": "missing evidence"})

    for cid, label in (("hardlink_X", "hardlink identifies same file"),
                       ("bind_X", "bind mount identifies same file")):
        r = find_row(cid)
        if x and r and x["connect_mm"] and r["connect_mm"]:
            same = ident_key(x["connect_mm"]) == ident_key(r["connect_mm"])
            checks.append({
                "check": label,
                "expected": "same identity as X",
                "observed": "same" if same else "different",
                "pass": same,
            })
        else:
            checks.append({"check": label, "pass": False, "observed": "missing evidence"})

    symlink = find_row("symlink_X")
    if x and symlink and x["connect_mm"] and symlink["connect_mm"]:
        same = ident_key(x["connect_mm"]) == ident_key(symlink["connect_mm"])
        checks.append({
            "check": "symlink execution resolves target executable",
            "expected": "same identity as X target",
            "observed": "same" if same else "different",
            "pass": same,
            "proc_exe": symlink.get("proc_exe"),
        })

    btrfs_x = find_row("btrfs_subvol_X")
    btrfs_y = find_row("btrfs_subvol_Y")
    collision_meta = artifact_text(d, "btrfs/collision-metadata.txt")
    if btrfs_x and btrfs_y and btrfs_x["connect_mm"] and btrfs_y["connect_mm"]:
        dev_ino_same = (
            btrfs_x["connect_mm"].get("dev") == btrfs_y["connect_mm"].get("dev")
            and btrfs_x["connect_mm"].get("ino") == btrfs_y["connect_mm"].get("ino")
        )
        gen_diff = btrfs_x["connect_mm"].get("generation") != btrfs_y["connect_mm"].get("generation")
        subvol_diff = (
            btrfs_x["connect_mm"].get("subvol_id") != btrfs_y["connect_mm"].get("subvol_id")
        )
        checks.append({
            "check": "Btrfs subvolume inode collision attempted",
            "expected": "same inode in different subvolumes",
            "observed": "same dev+ino" if dev_ino_same else "different dev or ino",
            "pass": dev_ino_same and subvol_diff,
            "generation_differs": gen_diff,
            "kernel_subvol_ids": [btrfs_x["connect_mm"].get("subvol_id"),
                                  btrfs_y["connect_mm"].get("subvol_id")],
            "kernel_subvol_ids_differ": subvol_diff,
            "candidate_dev_ino_distinguishes": not dev_ino_same,
            "candidate_dev_ino_gen_distinguishes": not (dev_ino_same and not gen_diff),
            "candidate_dev_subvol_ino_distinguishes": not dev_ino_same or subvol_diff,
            "candidate_uuid_subvol_ino_gen_distinguishes": True if subvol_diff else (not dev_ino_same or gen_diff),
        })
    else:
        checks.append({"check": "Btrfs subvolume inode collision", "pass": False,
                       "observed": "missing Btrfs event evidence"})

    # Atomic replacement must differ after replacement.
    ab = find_row("atomic_before")
    aa = find_row("atomic_after")
    if ab and aa and ab["connect_mm"] and aa["connect_mm"]:
        changed = ident_key(ab["connect_mm"]) != ident_key(aa["connect_mm"])
        checks.append({
            "check": "atomic replacement changes executable identity",
            "expected": "different identity after replacement",
            "observed": "different" if changed else "same",
            "pass": changed,
        })

    spoof_userns = find_row("spoof_userns_unmap")
    if spoof_userns and spoof_userns["connect_mm"] and spoof_userns["connect_stored"]:
        mm_vs_stored = ident_key(spoof_userns["connect_mm"]) != ident_key(spoof_userns["connect_stored"])
        stored_vs_exec = (ident_key(spoof_userns["connect_stored"]) ==
                          ident_key(spoof_userns["exec_mm"]))
        checks.append({
            "check": "stored-at-exec identity detects userns PR_SET_MM_MAP mm spoof",
            "expected": "mm differs from stored exec identity and stored matches original exec",
            "observed": (f"mm_matches_stored={not mm_vs_stored} "
                         f"stored_matches_exec={stored_vs_exec} "
                         f"mm_ino={spoof_userns['connect_mm'].get('ino')} "
                         f"stored_ino={spoof_userns['connect_stored'].get('ino')}"),
            "pass": mm_vs_stored and stored_vs_exec,
            "mm_spoof_changed_exe": mm_vs_stored,
            "stored_ident_preserved": stored_vs_exec,
        })
    else:
        checks.append({"check": "stored-at-exec identity detects userns PR_SET_MM_MAP mm spoof",
                       "pass": False, "observed": "missing spoof connect event evidence"})

    # PID reuse: old X and new pid_reuse share the same PID. Select each connect
    # by comm because both processes have the same pid.
    pidreuse_text = artifact_text(d, "lifecycle/pid_reuse.out")
    pidreuse_evidence = {}
    pr_match = re.search(r"PID_REUSE_CONFIRMED pid=([0-9]+)", pidreuse_text)
    if pr_match:
        pr_pid = int(pr_match.group(1))
        pr_conns = [e for e in events
                    if e.get("pid") == pr_pid and e.get("type") == "connect"
                    and e.get("dst_port") == 18080]
        old_conn = next((e for e in pr_conns if e.get("comm") == "X"), None)
        new_conn = next((e for e in pr_conns if e.get("comm") == "pid_reuse"), None)
        if old_conn and new_conn:
            old_mm = old_conn.get("mm")
            new_mm = new_conn.get("mm")
            new_stored = new_conn.get("stored")
            new_pid_only = new_conn.get("pid_only")
            pid_only_stale = (
                new_pid_only is not None and ident_key(new_pid_only) == ident_key(old_mm)
                and ident_key(new_pid_only) != ident_key(new_mm)
            )
            stored_new = (ident_key(new_stored) == ident_key(new_mm))
            different_exe = ident_key(old_mm) != ident_key(new_mm)
            pidreuse_evidence = {
                "pid": pr_pid,
                "old_comm": old_conn.get("comm"),
                "new_comm": new_conn.get("comm"),
                "old_mm": old_mm,
                "new_mm": new_mm,
                "new_stored": new_stored,
                "new_pid_only": new_pid_only,
                "old_connect_mm_inode": old_mm.get("ino") if old_mm else None,
                "new_connect_mm_inode": new_mm.get("ino") if new_mm else None,
                "new_stored_inode": new_stored.get("ino") if new_stored else None,
                "new_pid_only_inode": new_pid_only.get("ino") if new_pid_only else None,
                "pid_only_stale": pid_only_stale,
                "stored_matches_new_mm": stored_new,
                "stored_match_mm_flag": new_conn.get("stored_match_mm"),
                "pid_only_match_mm_flag": new_conn.get("pid_only_match_mm"),
            }
            checks.append({
                "check": "PID reuse: PID-only map is stale, composite/storage identity tracks new process",
                "expected": "new pid_only points to old X, new stored identity matches new mm",
                "observed": (f"old_ino={pidreuse_evidence['old_connect_mm_inode']} "
                             f"new_ino={pidreuse_evidence['new_connect_mm_inode']} "
                             f"new_stored={pidreuse_evidence['new_stored_inode']} "
                             f"new_pid_only={pidreuse_evidence['new_pid_only_inode']} "
                             f"pid_only_stale={pid_only_stale} stored_matches_new={stored_new}"),
                "pass": different_exe and stored_new and pid_only_stale,
                "details": pidreuse_evidence,
            })
        else:
            checks.append({"check": "PID reuse identification", "pass": False,
                           "observed": "missing old/new connect events"})
    summary_pidreuse = pidreuse_evidence

    spoof_text = artifact_text(d, "spoof/prctl-as-user.out")
    spoof_attempts = re.findall(r"^TEST=(\S+).*?(?:rc=(-?\d+).*?errno=(\d+) \(([^)]*)\))?", spoof_text, re.M)
    spoof_summary = {
        "raw_lines": [l for l in spoof_text.splitlines() if l.startswith(("TEST=", "PR_SET_MM_MAP_SIZE", "INITIAL", "USERNS_ROOT", "unshare", "userns_", "SPOOF_UNMAP", "AFTER_UNMAP", "SPOOF_CONNECT"))],
        "attempt_count": len([l for l in spoof_text.splitlines() if l.startswith("TEST=")]),
    }

    # Summaries
    summary = {
        "pass_dir": d,
        "event_count": len(events),
        "event_types": {t: sum(1 for e in events if e.get("type") == t)
                        for t in sorted({e.get("type") for e in events})},
        "observer_status": obs_status,
        "event_pid_count": len(by_pid),
        "lsm_event_count": len(lsm_events),
        "lsm_inode_storage_events": [
            {"pid": e.get("pid"), "comm": e.get("comm"),
             "bprm": e.get("bprm"), "inode_storage": e.get("inode_storage"),
             "inode_existing": e.get("inode_existing"), "count_before": e.get("extra")}
            for e in lsm_events if e.get("type") == "lsm_bprm"
        ],
        "case_count": len(case_rows),
        "checks": checks,
        "spoofing": spoof_summary,
        "btrfs_collision_metadata": collision_meta,
        "fsverity_metadata": artifact_text(d, "fsverity/metadata.txt"),
        "fsverity_measure": artifact_text(d, "fsverity/measure.txt"),
        "lsm_file": artifact_text(d, "env/environment.txt"),
        "lifecycle_pid_reuse": artifact_text(d, "lifecycle/pid_reuse.out"),
        "pid_reuse_evidence": summary_pidreuse,
        "security_ptrace": artifact_text(d, "security/ptrace.out"),
        "security_sockpass": (
            artifact_text(d, "security/sock_sender.out") +
            artifact_text(d, "security/sock_receiver.out")
        ),
        "security_scripts": artifact_text(d, "security/scripts.txt"),
        "security_binfmt": artifact_text(d, "security/binfmt-status.txt"),
        "security_ldpreload": artifact_text(d, "security/ldpreload.out"),
        "selinux_avc": artifact_text(d, "security/selinux-avc.txt"),
        "perf": {
            "connect_attached": artifact_text(d, "perf/connect-attached.txt").strip(),
            "connect_detached": artifact_text(d, "perf/connect-detached.txt").strip(),
            "exec_attached": artifact_text(d, "perf/exec-attached.txt").strip(),
            "exec_detached": artifact_text(d, "perf/exec-detached.txt").strip(),
        },
    }

    with open(os.path.join(d, "analysis.json"), "w") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")

    with open(os.path.join(d, "case-observations.tsv"), "w") as f:
        f.write("case_id\tpid\trc\texec_bprm_ino\texec_mm_ino\tconnect_mm_ino\tconnect_gen\tsubvol_id\tstored_ino\ttask_stored_ino\tpid_only_ino\tbprm_match_mm\tstored_match_mm\ttask_storage_match_mm\tlsm_match_exec\tinode_storage\tinode_count_before\tproc_exe\n")
        for r in case_rows:
            def ino(i):
                return i.get("ino") if i else "none"
            f.write("\t".join(str(x) for x in [
                r["case_id"], r["pid"], r["rc"],
                ino(r["exec_bprm"]), ino(r["exec_mm"]),
                ino(r["connect_mm"]),
                r["connect_mm"].get("generation") if r["connect_mm"] else "none",
                r["connect_mm"].get("subvol_id") if r["connect_mm"] else "none",
                ino(r["connect_stored"]), ino(r["connect_task_stored"]),
                ino(r["connect_pid_only"]),
                r["bprm_match_mm"], r["stored_match_mm"],
                r["task_storage_match_mm"], r["lsm_bprm_match_exec"],
                r["storage"]["inode_storage_flag"],
                r["storage"]["inode_count_before"], r["proc_exe"],
            ]) + "\n")

    # Human-readable summary
    lines = [
        f"Pass: {os.path.basename(d)}",
        f"BPF events: {len(events)} ({summary['event_types']})",
        f"Cases recorded: {len(case_rows)}",
        f"Observer loaded: {obs_status.get('loaded')} connect={obs_status.get('connect_program')}",
        f"LSM status: {obs_status.get('lsm')}",
        "",
        "Checks:",
    ]
    for c in checks:
        lines.append(f"  [{'PASS' if c.get('pass') else 'FAIL/NOT TESTED'}] {c['check']}: {c.get('observed')}")
    lines += ["", "Key case observations:"]
    for r in case_rows:
        if r["connect_mm"]:
            lines.append(
                f"  {r['case_id']}: pid={r['pid']} exec_bprm={ident_short(r['exec_bprm'])} "
                f"exec_mm={ident_short(r['exec_mm'])} connect_mm={ident_short(r['connect_mm'])} "
                f"stored={ident_short(r['connect_stored'])} match_stored={r['stored_match_mm']} "
                f"task_stored={ident_short(r['connect_task_stored'])} match_task={r['task_storage_match_mm']} "
                f"lsm={ident_short(r['lsm_bprm'])} lsm_match={r['lsm_bprm_match_exec']} "
                f"inode_count_before={r['storage']['inode_count_before']}"
            )
        else:
            lines.append(f"  {r['case_id']}: pid={r['pid']} no full connect identity evidence")
    lines += ["", "PR_SET_MM spoofing output:", spoof_text, "",
              "Btrfs collision metadata:", collision_meta, "",
              "fs-verity:", summary["fsverity_metadata"], summary["fsverity_measure"], "",
              "Security scripts:", summary["security_scripts"],
              "LD_PRELOAD:", summary["security_ldpreload"],
              "binfmt_misc:", summary["security_binfmt"],
              "ptrace:", summary["security_ptrace"],
              "sockpass:", summary["security_sockpass"],
              "Performance:", json.dumps(summary["perf"], indent=2), ""]
    with open(os.path.join(d, "analysis.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))

    if not events:
        print("ANALYSIS_ERROR: no BPF events", file=sys.stderr)
        return 3
    print("ANALYSIS_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
