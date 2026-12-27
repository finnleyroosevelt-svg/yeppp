# Stage 4.2 Independent Source Audit - Enforcement Spike

Repository: /home/entropy/Downloads/Obsidian-Linux
Branch: spike-enforcement
HEAD: 70c19b750787eeac035bc51066f74651567e9691
Scope: spikes/enforcement/ only. Production crates, packaging, and UI were not touched.
Method: static review of every file under spikes/enforcement/, the enforcement workflow, and the VM runner. No compilation, verifier, or runtime tests were run on this machine. Findings marked SOURCE can be checked from source alone; findings marked KVM need a real Fedora 44/45 guest.

## 1. Summary verdict

The spike is useful as an experiment. It is not correct or complete enough to treat as an enforcement design. It is not fundamentally unsuitable as a prototype, but it has critical source-level defects that must be fixed or experimentally disproven before any claim of enforcement:

- Identity is captured from mm->exe_file (good), but the identity that gets approved is transported through an untrusted file in /var/tmp (critical).
- The enforcement credential is a socket mark. Marks survive socket transfer via SCM_RIGHTS and fork, so an unapproved process can reuse an approved connected socket (critical).
- Executable identity is inode-based. Hardlinks and in-place replacement can preserve an approved identity (high).
- Scripts are identified by their interpreter, not by the script (high).
- Many documented test cases are not actually implemented, and several implemented tests are weak.

The CI workflow and VM runner are functional and enforce KVM (they fail if KVM is unavailable). Only Fedora 44 is tested; no Fedora 45 job exists.

## 2. Files reviewed

- spikes/enforcement/bpf/enforcement_tracker.bpf.c
- spikes/enforcement/bpf/enforcement_event.h
- spikes/enforcement/src/enforce_loader.c
- spikes/enforcement/src/test-client.c
- spikes/enforcement/scripts/* (including run-enforcement-vm.sh, guest-run-enforcement.sh, analyze.py)
- spikes/enforcement/config/kernel-update.lock.json
- spikes/enforcement/README.md
- .github/workflows/enforcement-spike.yml
- tests/vm/config/acceleration.env

## 3. Identity integrity

### 3.1 exec identity capture

Location: enforcement_tracker.bpf.c:126-145 (handle_exec); read_task_ident 95-108; read_file_ident 68-93.
What it does: captures identity from current->mm->exe_file at sched_process_exec. Also reads bprm->file into ev.bprm but only ev.mm is stored.
Assessment: correct to use mm->exe_file over bprm->file for the recorded identity. bprm->file is diagnostic only.
Risk: timing of mm->exe_file assignment at sched_process_exec must be verified. KVM.

### 3.2 fork handling

Location: enforcement_tracker.bpf.c:181-210 (handle_fork).
What it does: reads parent identity from task storage, else proc_ident; creates child task storage first; on failure leaves child unknown (blocked).
Assessment: ordering is correct. Fail-closed on storage failure.
Risk: if parent has no recorded identity, child is not recorded and blocked. Acceptable (fail-closed).
Verification: SOURCE + KVM.

### 3.3 PID reuse and start-time

Location: enforcement_tracker.bpf.c:20-24 (proc_key); 147-149; 207-209.
What it does: keys proc_ident by tgid + start_boottime.
Assessment: start_boottime included, reducing PID-reuse collisions. Good.
Risk: start_boottime semantics across PID reuse must be verified. proc_ident is a hash with MAX_PROC 16384 entries (lines 16, 35); if full, bpf_map_update_elem fails and the process is not recorded -> blocked. Under load this can cause false denies. Medium.
Verification: KVM for start_boottime; SOURCE for map size.

### 3.4 executable replacement, scripts, symlinks, Btrfs

Location: read_file_ident 68-93; ident_equal 56-66; Btrfs handling 80-90.
What it does: identity = dev + ino + generation + uuid + (subvol if Btrfs). Symlinks resolved by kernel before mm->exe_file, so identity is the target file. Scripts: the interpreter binary becomes mm->exe_file, so a script's identity is the interpreter, not the script. Approving "script X" effectively approves the interpreter globally. High.
Risk: in-place replacement of an approved binary may not change inode/generation, so approval can survive content change. Hardlinks share inode/generation, so a hardlink to an approved binary gets the same identity. Both are high-severity bypasses.
Btrfs: subvol ID included. Good. If s_magic does not match Btrfs, has_subvol=0 and both sides compare equal on that field. Acceptable on non-Btrfs.
Verification: KVM for replacement/hardlink/memfd; SOURCE for structure.

### 3.5 spoofing/inheritance of approved identity

Location: handle_connect_enforce 214-290; handle_exec 126-145.
What it does: at connect time, reads recorded identity from task storage or proc_ident, re-reads current mm->exe_file, denies if they differ.
Assessment: re-check closes the exec-after-record gap partially. But identity is still inode-based (see 3.4).
Risk: an untrusted process cannot set mm->exe_file directly. But it can influence identity via hardlinks/in-place writes. KVM.

### 3.6 forked child behavior

Location: handle_fork 181-210.
What it does: child receives parent's identity in task storage and proc_ident.
Assessment: child treated as same identity as parent. By design for the test. But approval of a process implicitly approves all children. Whether acceptable depends on product policy; for an enforcement MVP, child inheritance should probably be explicit.
Verification: SOURCE (policy decision).

## 4. Approval and enforcement

### 4.1 identity transport (critical)

Location: enforce_loader.c:50-68 (save_ident/load_ident); handle_event 70-79.
What it does: the controller writes identity records to /var/tmp/obsidian-enforce/identity-X (mode 0644, dir 0755) whenever a ringbuf exec event for a process named X or Y arrives. do_approve reads identity from that file.
Assessment: critical defect. The identity that will be approved is read from a world-readable location with no integrity protection. An attacker can overwrite identity-X before approval, causing approval of an attacker-chosen identity (including a crafted enf_ident). Also the ringbuf handler only records comm starting with X or Y, so only those names are approvable.
Failure scenario: attacker writes a crafted identity file matching their own binary's identity, then runs enforce_loader approve X ...; controller approves attacker identity.
Smallest fix: transport identity in-process (controller keeps a map from pid/tgid+start_boottime to identity in memory), or approve by pid with kernel-verified identity.
Verification: SOURCE.

### 4.2 mark allocation

Location: enforce_loader.c:81-113 (allocate_mark); lines 21-23 (range).
What it does: monotonic allocation from 0x10000000-0x1FFFFFFF, persisted in pinned mark_allocator; never reuses; exhaustion refuses.
Assessment: monotonic allocation avoids reuse collisions. Good. But state is in a pinned map; if the map is deleted or reset, allocation restarts and can reuse marks. Also two concurrent controllers can allocate the same mark (no locking). Medium.
Verification: SOURCE.

### 4.3 approval sequence

Location: enforce_loader.c:187-245 (do_approve).
What it does: load identity -> allocate mark -> update BPF policy_map -> (optional) update policy_gen -> nft add element; on nft failure roll back BPF.
Assessment: BPF-first then nftables, rollback on nft failure, matches documented sequence. Good.
Risk: if process exits between BPF update and nft add, rollback only happens on nft failure. If nft add succeeds but process dies, mark leaks (acceptable, never reused).
Risk: policy_gen update is optional (only if gen != 0). If gen=0, generation check in BPF compares pol->generation (0) to policy_gen map value (initialized to 1 at load). They will never match, so approval with gen=0 is effectively unusable. Latent bug. Medium.
Verification: SOURCE.

### 4.4 userspace choosing/forging marks

Location: do_approve 187-245; mark allocated internally.
Assessment: userspace cannot choose the mark. But the controller runs as root. For unprivileged processes, setsockopt(SO_MARK) requires CAP_NET_ADMIN, so forgery is blocked (test J).
Verification: SOURCE + KVM for capability check.

### 4.5 mark collisions with other services

Location: nft-test-setup.sh; range enforce_loader.c:21-23.
Assessment: the reserved range is a convention only. The nftables backstop matches socket mark @approved_marks, so foreign marks not in the set are dropped. But if another service adds a mark in the range to its own set, no direct collision. However, if allocator state is lost/reset, a reused mark could collide with a foreign mark in the set. Also if a foreign service flushes or replaces the obsidian_test table, enforcement breaks. Medium.
Verification: SOURCE + KVM.

### 4.6 unapproved process obtaining approved socket (critical)

Location: handle_connect_enforce sets SO_MARK on the socket at connect time; nftables checks mark on output.
Assessment: mark is attached to the socket (sk), not the process. An approved process's socket can be passed to an unapproved process via fork or SCM_RIGHTS; the mark persists and the socket continues to pass the nftables backstop. The BPF identity check only runs at connect() in the caller's context, so a socket already connected by an approved process remains usable by anyone holding the fd. Critical bypass for established connections. Fundamental limitation of the SO_MARK model.
Failure scenario: approved process connects, passes fd via SCM_RIGHTS to unapproved process; unapproved process sends/receives on the established connection; nftables sees approved mark and allows.
Verification: KVM (test case F missing; must be added).

### 4.7 enforcement tied to process identity

Location: handle_connect_enforce 214-290.
Assessment: the BPF decision combines recorded identity, current mm->exe_file, policy lookup, generation, version, expiry, and scope. Reasonably tied to process identity at connect time. But the packet filter uses the socket mark, which is decoupled after connect. The trustworthy-process-identity property holds only at connect time.
Verification: SOURCE + KVM.

## 5. Revocation

### 5.1 new connections

Location: do_revoke 247-280.
What it does: nft delete element first, then BPF map delete; on nft failure aborts with BPF retained.
Assessment: after successful revoke, new connects: BPF policy deleted -> connect hook returns 0 (deny). Even if BPF stale, nft set no longer contains mark -> drop. Good.
Verification: SOURCE + KVM (test F).

### 5.2 established traffic

Location: nft-test-setup.sh; do_revoke.
Assessment: established sockets retain their mark. Whether traffic stops depends on nftables evaluating the mark against approved_marks on every output packet. Since the mark is removed from the set, subsequent packets should drop. But if the connection is idle and then sends, the first packet drops and the connection stalls. However, the mark remains on the socket, so if the mark is ever re-added (reuse), traffic resumes. Also if a foreign rule accepts before this chain, traffic may pass. Needs KVM verification with an actual data transfer during revocation (test case M).
Verification: KVM.

### 5.3 nft deletion failure

Location: do_revoke 264-270.
Assessment: if nft deletion fails, function aborts and BPF policy retained. Permission stays active in both layers. Fail-open-ish path. Medium/High. Should retry or at least report partial failure clearly.
Verification: SOURCE.

### 5.4 BPF deletion failure after nft deletion

Location: do_revoke 272-279.
Assessment: nft mark removed, BPF policy delete fails. Result: BPF still sets mark on connect, but nft drops because mark not in set. Effectively blocked for new connects, but stale BPF policy. Reconciliation required. Medium.
Verification: SOURCE.

### 5.5 any failure leaving permission active

Location: do_revoke 264-279; do_approve rollback.
Assessment: nft deletion failure leaves permission fully active (5.3). Approval rollback on nft failure is correct. If allocator update succeeded but policy update fails, mark is leaked but not active. Acceptable.
Verification: SOURCE.

### 5.6 socket destruction

Location: not implemented anywhere.
Assessment: revocation does not destroy existing sockets. Design relies on nftables dropping packets by mark. Inherent to SO_MARK. A stronger design would close sockets or use LSM.
Verification: SOURCE.

## 6. Expiry and clocks

### 6.1 userspace vs BPF vs nftables

Location: enforce_loader.c:198-205 (expiry calc); enforcement_tracker.bpf.c:285-290 (expiry check); nft-test-setup.sh (timed set).
Assessment: userspace uses CLOCK_MONOTONIC; BPF uses bpf_ktime_get_ns(). Both monotonic and exclude suspended time. Consistent in principle. nftables timed set uses its own timeout; precision and clock base may differ. Independent expiry can cause transient mismatch: BPF may allow while nft has expired the mark, or vice versa. Medium.
Verification: KVM (test G + suspend/resume).

### 6.2 suspend/resume

Location: clock choices above; no suspend handling in code.
Assessment: both clocks exclude suspended time, so an approval's lifetime extends across suspend by the suspend duration. nftables timeout behavior across suspend is not controlled by this code. Needs KVM test with actual suspend.
Verification: KVM.

### 6.3 stale permission in either layer

Location: do_approve (expiry_sec=0 => expiry_ns=0 never expires; nft element without timeout).
Assessment: if expiry_sec=0, both layers are permanent until revoke. If nft timeout and BPF expiry disagree, stale permission can remain in one layer. Medium.
Verification: KVM.

## 7. Failure and recovery

### 7.1 daemon crash

Location: do_load 115-161; signal handling 26.
Assessment: pinned maps/links survive. Enforcement stays active. But exec events stop being recorded, so no new identities are captured -> new processes blocked (fail-closed). On restart, do_load re-opens and re-pins; policy_gen is reset to 1, invalidating all prior policies (generation mismatch) -> all approved entries become unusable until re-approved. Coarse recovery: crash effectively revokes everything. Medium (acceptable but should be documented).
Verification: SOURCE + KVM (test E).

### 7.2 BPF detach/reload

Location: cleanup script; guest-run test H.
Assessment: cleanup script uses bpftool link detach pinned, then removes pins. Test H in guest-run removes the pinned link file with rm -f, which does not detach the program; it only removes the pin. The test is ineffective. Actual detach requires bpftool link detach. If the program is detached, cgroup hook absent -> no marking -> nftables drops all test traffic (fail-closed for the test destination). Acceptable fail-closed, but recovery requires reload.
Verification: KVM with proper detach.

### 7.3 nftables reload/flush

Location: scripts; no reconciliation in loader.
Assessment: if the nftables table is flushed or reloaded, approved_marks is empty and all test traffic drops, regardless of BPF state. No startup reconciliation exists. Medium.
Verification: KVM.

### 7.4 partial approval/revocation

Location: do_approve 187-245; do_revoke 247-280.
Assessment: approval has rollback for nft failure. Revocation has no rollback for BPF failure (permission becomes blocked, not active). Partial failures leave the system in a state requiring manual reconciliation. Medium.
Verification: SOURCE.

### 7.5 stale pinned maps/links/marks

Location: cleanup script; ensure_pin_dir.
Assessment: cleanup script detaches links then removes pins and table. But if a link pin file is removed without detach, the program stays attached (orphaned). Also stale identity-* files in /var/tmp are not cleaned. Medium.
Verification: SOURCE.

### 7.6 startup reconciliation

Location: do_load 115-161.
Assessment: no reconciliation of existing policy entries against nftables set, no cleanup of stale identities, no validation of allocator state. On restart with leftover pins, bpf_object__load creates a new object and re-pins over existing paths; behavior depends on libbpf version. Not tested. High.
Verification: KVM.

## 8. Kernel and Fedora compatibility

### 8.1 required config/helpers

Location: BPF program uses BPF_MAP_TYPE_TASK_STORAGE, raw_tracepoint/sched_process_exec, tp_btf/sched_process_fork, tracepoint/sched_process_exit, cgroup/connect4, bpf_setsockopt(SOL_SOCKET, SO_MARK), bpf_ktime_get_ns, bpf_ringbuf_output, CO-RE (bpf_core_read).
Assessment: requires CONFIG_BPF, CONFIG_BPF_SYSCALL, CONFIG_BPF_JIT, CONFIG_CGROUP_BPF, CONFIG_DEBUG_INFO_BTF. CONFIG_BPF_LSM is NOT required. Requires cgroup v2 mounted and BPF fs mounted. Requires /sys/kernel/btf/vmlinux. Fedora 44/45 likely satisfy these, but must be verified in KVM. bpf_setsockopt with SO_MARK in cgroup/connect4 is the key capability to prove. The Btrfs cast uses a direct offset (__builtin_offsetof) rather than CO-RE; if layout differs across kernels it could be wrong, but Btrfs layout is stable.
Verification: KVM.

### 8.2 Fedora 44 vs 45

Location: .github/workflows/enforcement-spike.yml (only enforcement-fedora-44 job).
Assessment: the workflow tests only Fedora 44. The user requires both kernels. No Fedora 45 job exists. The runner installs the pinned updated Fedora 44 kernel (7.3.11-200.fc44) and runs twice on each kernel, but only Fedora 44. Medium/High.
Verification: SOURCE.

### 8.3 optional capabilities assumed present

Location: Btrfs handling 80-90; guest-prepare.sh installs packages.
Assessment: Btrfs is optional; code guards with s_magic check. Package installation in guest assumed to succeed (dnf). Kernel BTF assumed present (guest-build.sh tests -r /sys/kernel/btf/vmlinux). If BTF absent, build fails fast. Acceptable.
Verification: SOURCE.

## 9. Existing tests and CI

### 9.1 workflow and runner

Location: .github/workflows/enforcement-spike.yml; spikes/enforcement/scripts/run-enforcement-vm.sh.
Assessment: functional. Reads tests/vm/config/acceleration.env (QEMU_ACCEL=kvm). Fails if KVM unavailable (no silent container substitution). Boots a Fedora 44 guest, sets up a peer server at 192.0.2.1:18080, runs the experiment twice on the image kernel, installs the pinned updated kernel, reboots, runs twice again. Uploads artifacts. Good.
Verification: SOURCE.

### 9.2 test harness defects

Location: guest-run-enforcement.sh (various).
Findings:
- Test A runs before nft setup (control, enforcement disabled) and expects connectivity; the peer server makes this meaningful.
- Test C runs X as obsidian-test via runuser to record identity, then approves; identity recording depends on controller ringbuf handling and a 1s sleep; race-prone.
- Test H removes a pin file instead of detaching; ineffective.
- Test I does not attempt any impersonation; only runs unapproved Y.
- Test J forges mark as unprivileged user; only proves capability gating, not nft behavior for a forged mark set by a privileged process.
- Test K is best-effort and may report NOT_TESTED.
- analyze.py only summarizes tests A,B,C,F,G,H; ignores C2,D,E,I,J,K.
Verification: SOURCE.

### 9.3 source-level vs runtime tests

Source-level checks performed: bash -n, Python ast.parse (per prior summary). These do not exercise BPF verifier or kernel behavior.
No compilation, verifier acceptance, or runtime verification has been performed (per prior summary). All kernel behavior claims are unverified.

## 10. Test case assessment (A-M)

| Case | Status | Notes |
|------|--------|-------|
| A. No approval: blocked | Partially | BPF returns 0, connect fails EPERM. Peer server exists. KVM needed. |
| B. Approve X: X connects, Y cannot | Partially | Identity transport defect (4.1) can invalidate. Peer server exists. KVM needed. |
| C. X and Y same destination | Covered by scope test C2 | Scope check at BPF 255-260. KVM needed. |
| D. Copy/replace executable after approval | Not tested | Hardlink/in-place replacement bypass risk (3.4). KVM needed. |
| E. Fork approved process | Covered by test D | Child inherits identity (3.6). KVM needed. |
| F. SCM_RIGHTS transfer | Not tested | Critical bypass (4.6). Must add test. KVM needed. |
| G. Revoke during active connection | Partially (test F) | Established traffic behavior unverified (5.2). KVM needed. |
| H. Kill daemon during active traffic | Partially (test E) | Pins survive; new identities not recorded; generation resets on restart (7.1). KVM needed. |
| I. Detach eBPF | Flawed (test H) | Pin removal != detach. KVM needed with proper detach. |
| J. Expiry incl. suspend/resume | Partially (test G) | Suspend not tested (6.2). KVM needed. |
| K. Forced failures between layers | Not tested | Failure paths exist (5.3-5.4) but no test. KVM needed. |
| L. Mark collisions | Not tested | Convention only (4.5). KVM needed. |
| M. Existing/new connections after revocation | Partially | New connections blocked; established traffic unverified (5.2). KVM needed. |

## 11. SO_MARK vs BPF LSM comparison

### SO_MARK (current)

Strengths:
- Simple, uses standard cgroup/connect4 and nftables.
- Packet filter is in nftables, independent of BPF lifecycle for traffic already marked.
- Fail-closed when BPF absent (no mark -> drop).

Weaknesses:
- Mark is a socket property, not a process property; survives fork and SCM_RIGHTS transfer (4.6, critical).
- Mark can be set by any process with CAP_NET_ADMIN (forgery by privileged process).
- Mark collisions possible (4.5).
- Revocation relies on mark removal from nft set; established sockets keep mark.
- Identity check happens only at connect time; later traffic is not re-attributed.

### BPF LSM (candidate)

Required hooks for MVP:
- bpf_lsm/socket_connect (or socket_create + connect) to enforce identity at connect.
- Possibly bpf_lsm/socket_sendmsg to re-check identity on each send, which would close the SCM_RIGHTS and fork-reuse gaps because the check runs in the sending process's context.
- bpf_lsm/socket_recvmsg if receive-side attribution matters.

Semantics needed:
- LSM programs must be sleepable where required; BPF LSM must be enabled in kernel config (CONFIG_BPF_LSM, CONFIG_LSM includes bpf).
- Identity capture at exec/fork still required; LSM does not replace that.
- Expiry still requires a clock; LSM hook must check policy expiry.
- Revocation: deleting the policy entry causes subsequent hook calls to deny; established connections are checked per send if sendmsg hook is used.

Experiments required to prove LSM:
1. Confirm CONFIG_BPF_LSM=y and bpf in LSM list on Fedora 44/45.
2. Confirm the needed hooks exist and are attachable.
3. Measure per-send overhead with sendmsg hook on the test workload.
4. Verify that an SCM_RIGHTS-transferred socket is blocked on send by an unapproved process.
5. Verify revocation stops established traffic when using sendmsg hook.
6. Verify no deadlocks or verifier rejections.

Assessment: BPF LSM is a better fit for process-bound enforcement if socket_sendmsg hook is used, but it is not a silver bullet: it still depends on exec identity capture, fork handling, and expiry; it adds overhead; and availability must be proven. It does not by itself solve hardlink/in-place identity issues. A hybrid (LSM for connect + sendmsg, no marks) may be the smallest defensible design, but requires experiments.

## 12. Consolidated findings

| # | Severity | Area | Location | Summary |
|---|----------|------|----------|---------|
| 1 | Critical | Approval | enforce_loader.c:50-79 | Identity approved from untrusted /var/tmp file; attacker can substitute identity. |
| 2 | Critical | Enforcement | enforcement_tracker.bpf.c:214-290, nft backstop | Socket mark survives fork and SCM_RIGHTS; unapproved process can reuse approved connected socket. |
| 3 | High | Identity | read_file_ident 68-93 | Inode/generation identity can survive in-place replacement and hardlinks. |
| 4 | High | Identity | handle_exec 126-145 | Scripts are identified by interpreter, not script. |
| 5 | High | Recovery | do_load 115-161 | No startup reconciliation; restart resets generation and invalidates all policies. |
| 6 | High | Kernel compat | workflow | Only Fedora 44 tested; no Fedora 45 job. |
| 7 | Medium | Enforcement | do_approve 187-245 | gen=0 approvals can never match policy_gen (initialized to 1). |
| 8 | Medium | Revocation | do_revoke 264-270 | nft deletion failure leaves permission fully active. |
| 9 | Medium | Maps | enforcement_tracker.bpf.c:16,35 | proc_ident limited to 16384 entries; full map causes false denies. |
| 10 | Medium | Expiry | clock handling | nftables independent timeout can mismatch BPF/userspace expiry. |
| 11 | Medium | Tests | test H | Pin removal does not detach program. |
| 12 | Medium | Btrfs | read_file_ident 80-90 | Direct offset cast, not CO-RE; verify on both kernels. |
| 13 | Low | Allocator | allocate_mark | Monotonic state loss can reuse marks; concurrent controllers can collide. |
| 14 | Low | Expiry | expiry_ns=0 | Permanent approvals when expiry_sec=0. |

## 13. What can be verified from source alone vs KVM

Source alone: identity transport defect (1), gen=0 bug (7), nft failure path (8), map size (9), script identity (4), recovery coarseness (5), allocator properties (13), test harness defects.
Requires KVM: all kernel behavior, verifier acceptance, helper availability, exec timing, fork identity propagation, SCM_RIGHTS bypass, established traffic revocation, suspend/resume, Btrfs collision, LSM feasibility, Fedora 45 support.

## 14. Recommendation (no implementation yet)

1. Fix the identity transport before any runtime claim: approve by kernel-verified identity, not by /var/tmp file.
2. Add missing tests: SCM_RIGHTS (F), executable replacement/hardlink (D), forced layer failures (K), established-traffic revocation (M), proper detach (I), suspend/resume (J), mark collision (L). Update analyze.py to cover all cases.
3. Add a Fedora 45 job to the workflow, or document Fedora 44-only scope.
4. Decide whether to adopt BPF LSM with socket_sendmsg for process-bound enforcement; run the LSM experiments in section 11 before committing to it.
5. Only then run Fedora 44/45 KVM experiments and produce the final evidence report (Source implemented / Compiled / Verifier accepted / Runtime verified / Failed / Not tested).

## 15. Constraints honored

No source files were modified. No packages installed. No sudo, containers, or VMs used. No commits, pushes, or cleanup performed. Untracked export files preserved. Windows repository not touched. Audit written to spikes/enforcement/STAGE4_2_AUDIT.md.
