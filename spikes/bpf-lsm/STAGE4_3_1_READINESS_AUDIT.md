# Stage 4.3.1 Readiness Audit - BPF LSM Prototype

Repository: /home/entropy/Downloads/Obsidian-Linux
Branch: spike-bpf-lsm
Base HEAD: 70c19b750787eeac035bc51066f74651567e9691
Scope: spikes/bpf-lsm/ and .github/workflows/bpf-lsm-spike.yml only.
Method: static review of the prototype source and workflow. No compilation, verifier, or runtime test was run locally.

## 1. Files reviewed

- spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c
- spikes/bpf-lsm/bpf/enforcement_event.h
- spikes/bpf-lsm/src/bpf_lsm_loader.c
- spikes/bpf-lsm/scripts/guest-build.sh
- spikes/bpf-lsm/scripts/guest-run-bpf-lsm.sh
- spikes/bpf-lsm/scripts/run-bpf-lsm-vm.sh
- spikes/bpf-lsm/scripts/cleanup-bpf-lsm.sh
- .github/workflows/bpf-lsm-spike.yml
- spikes/enforcement/STAGE4_2_AUDIT.md
- spikes/bpf-lsm/STAGE4_3_BPF_LSM_REPORT.md

## 2. Stage 4.2 findings carried into Stage 4.3

Confirmed from source:

1. Untrusted /var/tmp identity transport.
   Old location: spikes/enforcement/src/enforce_loader.c:50-79.
   Stage 4.3 status: addressed in source. The new loader stores identity in memory only:
   spikes/bpf-lsm/src/bpf_lsm_loader.c:24-58.
   do_approve reads load_ident from id_store, not from a file:
   spikes/bpf-lsm/src/bpf_lsm_loader.c:141-146.
   Runtime proof still required.

2. SO_MARK survives fork and SCM_RIGHTS.
   Old location: spikes/enforcement/bpf/enforcement_tracker.bpf.c:214-290.
   Stage 4.3 status: addressed in design. No SO_MARK use is present in the BPF program or loader. Enforcement is performed in lsm/socket_connect and lsm/socket_sendmsg:
   spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:250-295 and :297-354.
   Runtime proof still required, especially SCM_RIGHTS and fork.

Other carried findings:

- Inode-based identity can survive replacement and hardlinks.
  Location: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:74-109.
  Status: unchanged. This remains a limitation, not fixed by LSM.

- Scripts are identified by interpreter.
  Location: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:111-124 and :163-199.
  Status: unchanged. This remains a limitation.

- No startup reconciliation.
  Location: spikes/bpf-lsm/src/bpf_lsm_loader.c:76-139.
  Status: unchanged. The loader pins maps and links but does not reconcile stale entries.

- nftables deletion failure leaves permission active.
  Status: not applicable to the BPF LSM prototype because nftables is not used in this spike. This must be revisited before production integration.

## 3. Source-level review of the BPF LSM prototype

### 3.1 Kernel-derived process identity

Location: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:74-124.

What it does:
- read_file_ident reads dev, ino, generation, mode, size, superblock UUID, and Btrfs subvolume ID from file/inode data.
- read_task_ident reads current->mm->exe_file and converts it with read_file_ident.
- ident_equal compares dev, ino, generation, UUID, has_uuid, has_subvol, and subvol_id.

Assessment:
- Identity is derived from kernel objects, not caller-supplied data.
- Btrfs subvolume handling is included.
- The Btrfs branch uses a direct struct offset cast at lines 96-106, not CO-RE. This is a portability risk across kernels.

Source-level conclusion: acceptable for a spike, but the Btrfs cast must be tested on both Fedora kernels.

### 3.2 Exec and fork identity tracking

Location:
- raw_tracepoint/sched_process_exec: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:163-199.
- tp_btf/sched_process_fork: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:201-233.

What it does:
- At exec, records mm->exe_file identity into task storage and into proc_ident keyed by tgid + start_boottime.
- At fork, copies parent identity into child task storage first, then into proc_ident for the child.

Assessment:
- The fork path creates child storage before proc_ident. This is fail-closed for storage failure.
- The exec path updates proc_ident after task storage. If proc_ident update fails, the task storage still has identity and enforcement can use it.

Source-level conclusion: structurally sound. Runtime verification is required for exec timing and fork propagation.

### 3.3 PID reuse and identity lifetime

Location:
- struct proc_key: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:13-17.
- proc_ident update in handle_exec: lines 185-189.
- proc_ident update in handle_fork: lines 228-230.
- cleanup in handle_exit: lines 235-248.

What it does:
- proc_ident is keyed by tgid and start_boottime.
- handle_exit deletes the proc_ident entry for the exiting task.

Assessment:
- Including start_boottime reduces PID reuse collisions.
- handle_exit cleans only the task that exits. For a multi-threaded process, this may remove an entry while other threads remain. This is a possible correctness gap.
- proc_ident has 16384 entries. Under high process churn, map exhaustion can cause false denies.

Source-level conclusion: better than PID-only keying, but thread lifetime and map pressure need runtime and load testing.

### 3.4 socket_connect enforcement

Location: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:250-295.

What it does:
- Allows non-test destinations immediately.
- For the test destination, requires a recorded identity for the current task.
- The identity must be approved in policy_map, with matching version and generation, and not expired.
- Returns -EPERM for unknown or unapproved identity.

Assessment:
- The hook runs in the connecting process context.
- It re-checks the current executable identity through current_approved at lines 136-161.
- It does not rely on SO_MARK.

Source-level conclusion: defensible for the connect path.

### 3.5 socket_sendmsg enforcement

Location: spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:297-354.

What it does:
- Determines the destination from msg_name first, then from sk_daddr/sk_dport.
- Allows other destinations.
- For the test destination, requires current task identity to be approved.
- Returns -EPERM for unknown or unapproved identity.
- If destination cannot be determined, returns 0.

Assessment:
- This is the main control against socket reuse. Because socket_sendmsg runs in the sending process context, an unapproved process sending through an inherited or transferred socket is checked against its own identity.
- The fail-open behavior at lines 326-328 is a limitation. If the destination cannot be resolved, enforcement is skipped. This should be reviewed before production use.

Source-level conclusion: the design addresses the SO_MARK fork and SCM_RIGHTS gap, subject to runtime verification.

### 3.6 Policy update path

Location: spikes/bpf-lsm/src/bpf_lsm_loader.c:39-58 and 141-192.

What it does:
- The daemon keeps name->identity records in memory.
- Exec events from the ringbuf populate that store.
- approve loads the in-memory identity and writes policy_map.
- revoke deletes the policy_map entry.

Assessment:
- This removes the /var/tmp identity transport defect.
- Identity is not accepted from userspace.
- Policy entries are keyed by kernel-derived identity.

Source-level conclusion: the critical identity transport defect is addressed in source.

### 3.7 Daemon crash and recovery

Location: spikes/bpf-lsm/src/bpf_lsm_loader.c:76-139.

What it does:
- Loads and pins maps and links.
- Runs a ringbuf polling loop until SIGTERM or SIGINT.
- On exit, closes the BPF object.

Assessment:
- Pinned links and maps survive daemon exit.
- Existing policy entries remain, so already-approved processes can still pass.
- New exec events are not recorded, so new processes fail closed.
- There is no startup reconciliation. Stale policy entries are not removed.

Source-level conclusion: fail-closed for new processes, but recovery and reconciliation are incomplete.

### 3.8 Fail-closed behavior

Locations:
- spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c:288-292 and 347-351.
- spikes/bpf-lsm/src/bpf_lsm_loader.c:85-89.

What it does:
- Unknown process identity returns -EPERM.
- Unapproved identity returns -EPERM.
- BPF object load failure causes the daemon to exit with an error.

Assessment:
- The enforcement hooks are fail-closed for the test destination.
- The loader returns -1 on load failure.
- The loader does not clean up partial pins or links if attachment fails at lines 99-118. This is a source-level defect.

### 3.9 Authenticated policy updates

Location: spikes/bpf-lsm/src/bpf_lsm_loader.c:141-211.

What it does:
- approve requires a prior in-memory identity record.
- revoke requires a prior in-memory identity record.
- Neither command accepts a raw identity from the caller.

Assessment:
- The approval credential is not caller-supplied.
- There is no separate authentication between CLI and daemon in this spike. The daemon is assumed to be privileged and local.

Source-level conclusion: sufficient for the spike, not sufficient for production IPC.

## 4. Test coverage in the prototype

The guest script covers:
- A: control before LSM load.
- B: default deny.
- C: approve X, deny Y.
- D: forked child.
- E: SCM_RIGHTS transfer.
- F: revoke during active connection attempt.
- G: remove link pin and test.

Not covered by the guest script:
- H: kill daemon during approved traffic.
- I: proper detach with bpftool link detach.
- J: expiry, including suspend/resume.
- K: forced policy update failures.
- L: write, writev, sendmsg, sendto, UDP.
- M: connected and unconnected sockets.

External packet capture:
- The VM runner starts a peer server at 192.0.2.1:18080. Client-side results are collected. Server-side accept evidence is not explicitly captured or asserted.

## 5. Workflow and kernel coverage

Location: .github/workflows/bpf-lsm-spike.yml.

Current state:
- Only Fedora 44 is tested.
- The workflow reads tests/vm/config/acceleration.env.
- It installs host dependencies and runs the VM script.
- It uploads artifacts.

Missing:
- No Fedora 45 job.
- No explicit /dev/kvm check step before the VM run. The VM runner performs a preflight, but the workflow does not expose it as a separate step.
- The VM script references spikes/bpf-lsm/config/kernel-update.lock.json, which does not exist in the repository.

## 6. Defects to fix before CI

1. Remove trailing non-C code from spikes/bpf-lsm/bpf/bpf_lsm_tracker.bpf.c.
2. Add fail-closed cleanup in the loader when LSM attachment fails.
3. Make expiry use a suspend-aware clock, or document why monotonic time is acceptable.
4. Create the missing kernel update lock or make the updated-kernel phase optional.
5. Add a Fedora 45 job and parameterize the VM runner.
6. Add H-M test cases to the guest script.
7. Add explicit /dev/kvm check to the workflow.

## 7. Source-level vs runtime evidence

Source-level only:
- Identity is kernel-derived.
- Identity is held in memory.
- SO_MARK is not used.
- Fork propagates identity in source.
- SCM_RIGHTS recipient is checked in sendmsg in source.
- Loader is fail-closed on load failure.

Requires KVM:
- Compilation and verifier acceptance.
- LSM attachability on Fedora 44 and 45.
- Fork behavior.
- SCM_RIGHTS behavior.
- Revocation of active traffic.
- Expiry, including suspend/resume.
- UDP and write paths.
- Performance.
