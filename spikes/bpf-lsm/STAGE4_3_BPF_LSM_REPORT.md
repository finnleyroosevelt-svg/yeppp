# Stage 4.3 BPF LSM Feasibility Report

Repository: /home/entropy/Downloads/Obsidian-Linux
Branch: spike-bpf-lsm
Base HEAD: 70c19b750787eeac035bc51066f74651567e9691
Prototype directory: spikes/bpf-lsm/

## 1. Confirmed Stage 4.2 findings

The two Critical findings were verified against source:

1. Identity transport via /var/tmp (enforce_loader.c:50-79). Confirmed: save_ident writes mode 0644 files under /var/tmp/obsidian-enforce; handle_event records only comm starting with X or Y; do_approve reads the file. An attacker can substitute the file before approval.
2. SO_MARK survives fork and SCM_RIGHTS (enforcement_tracker.bpf.c:214-290 plus nft backstop). Confirmed: connect-time mark is attached to sk, not to the process. The BPF identity check runs only at connect() in the caller context. A passed or inherited connected socket keeps its mark and passes nftables.

Other findings confirmed: inode-based identity can survive replacement/hardlinks (read_file_ident 68-93); scripts identified by interpreter (handle_exec 126-145); no startup reconciliation (do_load 115-161); nft deletion failure leaves permission active (do_revoke 264-270); gen=0 bug (do_approve 187-245); 16384-entry proc_ident map.

## 2. Fedora 44/45 capability results

NOT YET TESTED. No KVM evidence has been collected. The prototype and workflow are prepared but require a GitHub Actions run on branch spike-bpf-lsm. /dev/kvm was not used locally (constraint: no local VMs).

## 3. Hooks and identity-tracking approach tested

Prototype: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c

Identity capture (unchanged approach, retained):
- raw_tracepoint/sched_process_exec captures mm->exe_file identity into task storage and proc_ident hash keyed by tgid+start_boottime.
- tp_btf/sched_process_fork propagates identity to child task storage first, then proc_ident.
- tracepoint/sched_process_exit cleans proc_ident.

Enforcement (new, LSM):
- lsm/socket_connect: if destination is the test IP/port, require current task identity to be approved (policy present, not expired, generation/version match). Return -EPERM otherwise.
- lsm/socket_sendmsg: if destination resolves to the test IP/port (via msg_name or sk_daddr/sk_dport), require current task identity approved. Return -EPERM otherwise. Other destinations allowed.

Policy update path (authenticated):
- The daemon holds identity in memory (no /var/tmp file). Exec events from the ringbuf populate an in-memory name->identity store.
- approve reads the in-memory identity and writes policy_map directly. No userspace-supplied identity file.
- Revocation deletes the policy_map entry.

SO_MARK is not used in this prototype.

## 4. Results for each test case

NOT YET TESTED (no KVM run). Test script: spikes/bpf-lsm/scripts/guest-run-bpf-lsm.sh covers A-G.

## 5. External packet-capture evidence

NOT YET COLLECTED. The VM runner sets up a peer server at 192.0.2.1:18080; client-side results plus server-side accept logs are the evidence. No run performed.

## 6. Failure, revocation and recovery behavior

Designed behavior:
- Revocation deletes policy_map entry; subsequent connect/sendmsg calls deny.
- Daemon crash leaves LSM programs attached (pinned links) and policy_map intact; exec events stop being recorded so new processes are unknown and denied (fail-closed).
- Detaching a program by removing its pin does not detach it (same caveat as before); real detach requires bpftool link detach.
- No startup reconciliation of stale policy entries; documented limitation.

## 7. Performance measurements

NOT MEASURED. No runtime run.

## 8. Remaining security limitations

- Executable identity is still inode-based: hardlinks and in-place replacement can preserve an approved identity.
- Scripts are identified by interpreter, not script.
- LSM program availability depends on CONFIG_BPF_LSM and bpf in the LSM list; socket_connect may fail to attach on some kernels (documented for some x86/ARM64).
- socket_sendmsg hook covers sendmsg/sendto/write/writev on sockets, but async I/O paths (io_uring) may bypass or require separate handling; not tested.
- No cgroup backstop; if LSM programs detach, enforcement disappears.
- No revocation of already-in-flight data; sendmsg check is per send.

## 9. Recommendation

NOT YET DETERMINED. Pending KVM evidence. The prototype is prepared and the workflow is ready. Push branch spike-bpf-lsm and run the workflow to collect evidence, then update this report.

## 10. Blockers

- GitHub credentials unavailable: push of spike-bpf-lsm and CI execution are blocked.
- No local toolchain (clang/bpftool/gcc): compilation cannot be checked locally; CI must compile.
- KVM not used locally per constraints.
