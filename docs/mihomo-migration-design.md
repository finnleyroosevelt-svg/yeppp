# Obsidian Linux — Mihomo Migration Technical Design

> Status: implemented in the adapter/service/runtime/process modules and
> integration tests. The legacy `crates/obsidian-engine` runtime has been
> removed from the workspace, package, SELinux policy and service wiring.
> `DnsCache` was removed. This document remains the design record.

Status: design only. No implementation, deletion, commit, or push is authorized by this document.

## 1. Objective

Replace Obsidian's custom first-party proxy and packet-processing engine with Mihomo as an independent external process, while keeping Obsidian's own Core, daemon, CLI, authorization, profile ownership, firewall, nftables, eBPF identity, and TUN ownership. A small first-party Rust adapter integrates Mihomo with the existing daemon and typed IPC.

Obsidian remains the sole authority for TUN creation, interface configuration, routing, firewall policy, DNS policy enforcement, and cleanup.

## 2. Exact Mihomo release

- Project: MetaCubeX/mihomo
- Release: v1.19.36
- Published: 2026-12-24T13:46:01Z
- Tag commit: d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0
- Source tag: https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.36.tar.gz
- License: GPL-3.0 (LICENSE in the tagged source)
- Binary for Fedora 45 x86_64: mihomo-linux-amd64-v1.19.36.gz
- SHA-256 of .gz asset: 05b3d60ccfd828ce62f5b70e1e24f15b8e4cda312e4795d82775ed3ce0c0ffcf
- SHA-256 of unpacked binary: 63e07c9ba9de49c6f5433bfeb4690a4b79e7542f1c8f50f14d708b3399fbeff9
- Binary version string: Mihomo Meta v1.19.36 linux amd64 with go1.26.12, slim tags: no_naive, no_tailscale, no_zerotier, no_easytier
- Controller protocol: Clash-compatible REST API over a private Unix socket only; TCP controller disabled
- TUN implementation: sing-tun with system stack (`!with_gvisor`), supports `file-descriptor`

Supply-chain note: the repository's current default branch carries a different `LICENSE` file. That default-branch metadata does not describe the pinned release. The exact license for the immutable source commit being distributed is the license in the tagged source at commit `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`, which is GPL-3.0. Pin the release tag and commit above for all distribution and legal review. Do not copy or vendor upstream source code. An internal technical proof of concept may use an unmodified separately executed Mihomo binary; legal review remains a mandatory gate for any release or distribution.

## 3. TUN ownership and file-descriptor passing

Obsidian keeps full ownership of TUN creation and configuration. Mihomo only receives a separate duplicated descriptor and uses it for packet I/O.

Verified Mihomo v1.19.36 / sing-tun v0.4.30 behavior:

- `tun.file-descriptor` must be greater than zero.
- Mihomo calls `TUNGETIFF` on the descriptor to obtain the interface name.
- Mihomo passes the descriptor to sing-tun and uses it for packet I/O.
- Mihomo does not create, configure, or destroy the interface.

Helper responsibilities:

- The helper creates `/dev/net/tun` with `O_RDWR`.
- The helper sets `IFF_TUN | IFF_NO_PI`.
- The helper configures the MTU, IPv4 and IPv6 addresses, and link state.
- The helper sets interface flags and nonblocking operation as required by Obsidian.
- The helper installs Obsidian-owned routes and nftables policy.
- The helper returns the open TUN file descriptor to the adapter over `SCM_RIGHTS` on the helper Unix socket.
- The helper retains its original descriptor for cleanup and does not close it on Mihomo shutdown.

Adapter responsibilities:

- The adapter receives the helper descriptor at an arbitrary kernel number `K`.
- The adapter duplicates it to a fixed descriptor number `F` using child-specific descriptor inheritance, not a global `FD_CLOEXEC` change that could leak descriptors into other subprocesses.
- The adapter clears `FD_CLOEXEC` only on descriptor `F`.
- The adapter closes descriptor `K` after duplication.
- The inherited descriptor number must match the value in `tun.file-descriptor`.
- The adapter writes the Mihomo configuration with:
   - `tun.enable: true`
   - `tun.device: <obsidian tun name>`
   - `tun.file-descriptor: F`
   - `tun.stack: system`
   - `tun.auto-route: false`
   - `tun.auto-redirect: false`
   - `tun.mtu: <mtu>`
   - `dns-mode` configured so Mihomo does not modify Obsidian's system DNS configuration.
- The adapter spawns Mihomo as an unprivileged child. Descriptor `F` is inherited by Mihomo at the same number.
- Mihomo calls `TUNGETIFF` on descriptor `F`, obtains the interface name, and uses the already-open descriptor for packet I/O.
- Mihomo closes its own descriptor during shutdown.
- Obsidian retains its original descriptor and owns cleanup.
- On stop or crash, the adapter stops Mihomo, waits for the datapath to drain, then calls `DestroyTun` on the helper and closes descriptor `F`.

How the adapter proves the child receives and uses the intended descriptor:

- Before exec, the adapter records the intended descriptor number `F` and the expected interface name from `TUNGETIFF`.
- After Mihomo starts, the adapter reads `/proc/<mihomo pid>/fd/F` and confirms it resolves to the same TUN device.
- The adapter calls `TUNGETIFF` on `/proc/<mihomo pid>/fd/F` and confirms the interface name matches the Obsidian TUN name.
- The adapter checks `/proc/<mihomo pid>/status` for `CapEff: 0000000000000000`.
- The adapter verifies no other unexpected file descriptors were inherited by checking that only descriptor `F` is present for the TUN device.

Requirements and checks:

- The helper descriptor must be opened `O_RDWR`.
- The adapter must verify the descriptor supports `TUNGETIFF` before starting Mihomo.
- Mihomo must run with an empty capability set and `no_new_privs`.
- `/proc/<mihomo pid>/status` must show `CapEff: 0000000000000000`.
- Obsidian routes and nftables rules must remain authoritative.
- auto-route and auto-redirect remain disabled.
- If Mihomo exits unexpectedly, the adapter restarts it using the same descriptor when possible. If the descriptor is no longer valid, the adapter recreates the TUN through the helper.
- The daemon's existing crash-recovery loop restarts the adapter if it exits. The adapter is responsible for TUN cleanup before exit.

Open verification item: whether sing-tun sets the descriptor to non-blocking mode itself. The design requires a PoC that checks `O_NONBLOCK` behavior. If Mihomo requires a non-blocking descriptor, the adapter sets `O_NONBLOCK` before exec. If it requires blocking mode, the adapter leaves it blocking. This must be verified on GitHub-hosted Linux.

## 4. Daemon, adapter, and Mihomo responsibilities

Daemon (privileged, keeps current authority):

- Firewall rules, nftables, eBPF identity, app authorization.
- Privileged helper socket and TUN creation/route/firewall configuration.
- Supervision of the adapter process with executable identity checks and restart.
- Obsidian daemon authorization for every management operation.
- Profile and subscription storage where it already exists at daemon level.

Adapter (unprivileged, replaces the custom networking engine):

- Listen on the engine Unix socket used by the daemon.
- Enforce that only the daemon (peer UID and PID) may connect.
- Keep Obsidian's `ProfileManager` for import, export, validation, and storage.
- Generate Mihomo configuration from validated Obsidian profile data.
- Manage the Mihomo child process and its private controller socket.
- Pass the TUN descriptor to Mihomo.
- Map `EngineRequest` operations to Mihomo controller calls.
- Track Mihomo health, PID, restarts, errors, and TUN state.
- Clean up Mihomo and TUN resources on shutdown or crash.

Mihomo (unprivileged, separate binary):

- Proxy protocol support: Shadowsocks, VLESS and VMess with TCP/UDP, WebSocket, TLS/uTLS and REALITY. Removed slim features are rejected.
- Proxy groups, node selection, latency testing.
- DNS resolution and fake-IP handling as configured.
- Routing rules evaluation.
- TUN packet forwarding using the inherited descriptor.
- No firewall, route, TUN creation, or capability use.

## 5. Controller socket security

Important correction: Mihomo does not validate the configured API secret for requests received through its Unix controller socket. Do not rely on that secret for Unix socket authentication.

- Mihomo must use `external-controller-unix` pointing to a private socket, for example `/run/obsidian/mihomo.sock`.
- The TCP `external-controller` must be empty or disabled. No TCP controller listener is allowed.
- Use a private runtime directory with strict ownership and permissions.
- Socket permissions: `0600`, owned by the adapter user.
- The socket directory must be `0700` or stricter and owned by the adapter user.
- Mihomo runs under a restricted service identity with no capabilities.
- Only the Obsidian adapter should access the controller. The daemon does not contact Mihomo directly.
- The controller secret may still be generated and stored in the configuration file, but it is not an authentication mechanism for the Unix socket. Security relies on filesystem permissions, ownership, and the restricted service identity.
- The adapter must verify the socket is not world-accessible before use.

## 6. IPC-to-Mihomo capability mapping

The adapter preserves the typed `EngineRequest`/`EngineResponse` contract. Operations that Mihomo cannot represent are reported explicitly rather than emulated silently.

| EngineRequest | Owner | Mihomo operation or status |
|---|---|---|
| Hello | adapter | Ok |
| Shutdown | adapter | stop Mihomo, destroy TUN, close socket |
| Status | adapter | adapter-tracked status plus Mihomo PID |
| Diagnostics | adapter | adapter process stats; Mihomo version from `/version` |
| Compatibility | adapter | static feature matrix |
| ProfileList | Obsidian | ProfileManager |
| ProfileImport | Obsidian | ProfileManager |
| ProfileImportUrl | Obsidian | fetch plus ProfileManager |
| ProfileExport | Obsidian | ProfileManager |
| ProfileShow | Obsidian | ProfileManager |
| ProfileUse | adapter | generate config, start or restart Mihomo |
| ProfileUpdate | adapter | fetch, update profile, reapply if active |
| ProfileDelete | Obsidian/adapter | delete profile; stop services if active |
| ProfileValidate | adapter | Obsidian validation plus `mihomo -t` |
| ProxyList | Mihomo | GET /proxies |
| ProxySelect | Mihomo | PUT /proxies/{group}; group-specific selection only; no single global selector unless Obsidian defines a default group |
| ProxyTest | Mihomo | GET /proxies/{name}/delay |
| ProxyLatency | Mihomo | GET /proxies/{name}/delay |
| ProxyGroupShow | Mihomo | GET /group/{name} or /proxies/{name} |
| ProxyGroupTest | Mihomo | GET /group/{name}/delay |
| GroupList | Mihomo | GET /group |
| GroupSelect | Mihomo | PUT /proxies/{group} |
| RoutingRulesList | Mihomo | GET /rules |
| RoutingTest | redesign or remove | redesign as a real traffic probe reporting the actual matched Mihomo rule and proxy chain, or remove from initial release |
| RoutingValidate | adapter | run `mihomo -t` on generated config |
| ProviderList | Mihomo | GET /providers/proxies |
| ProviderUpdate | Mihomo | PUT /providers/proxies/{name} |
| DnsStatus | Mihomo/partial | GET /configs and parse DNS section |
| DnsCache | removed | operation removed; retain supported DNS diagnostics and DNS cache clearing |
| DnsCacheClear | Mihomo | POST /cache/dns/flush |
| DnsTest | Mihomo | GET /dns/query?name=... |
| TunStatus | adapter | adapter-tracked TUN state; Mihomo has no TUN status endpoint |
| ConnectionDiagnostics | Mihomo | GET /connections |

Unsupported or partial operations must be listed in the compatibility matrix returned by `EngineRequest::Compatibility`.

IPC changes required:

- `RoutingTest` is redesigned as a real traffic probe reporting the actual matched Mihomo rule and proxy chain, or removed from the initial release.
- `DnsCache` enumeration is removed. Supported DNS diagnostics and `DnsCacheClear` remain.
- `ProxySelect` changes to group-specific selection. No single global selector is assumed unless Obsidian explicitly defines one as its default group.
- The compatibility matrix must reflect these changes.

## 7. Profile and configuration ownership

- Preserve the original imported Mihomo YAML as the canonical configuration source.
- Do not create a lossy conversion through an incomplete Obsidian schema.
- Obsidian owns profile metadata, safe activation, persistence, and update safety.
- Mihomo owns parsing and interpretation of its supported networking configuration.
- The adapter generates a complete Mihomo configuration from a validated Obsidian profile, without silently discarding supported directives.
- Every security-relevant field is set explicitly by Obsidian. Mihomo defaults must not leak through.
- Mixed port is disabled (`mixed-port: 0`, `allow-lan: false`).
- Controller uses the private Unix socket only.
- TUN uses the passed descriptor and disables auto-route and auto-redirect.
- DNS uses only the configured resolvers. No public fallback resolver may be added.
- Proxy providers are passed through to Mihomo. Obsidian validates their URLs before generation.
- Unsupported profile directives are rejected during validation, not discarded silently.
- Define one authoritative subscription update mechanism owned by Obsidian. Mihomo does not fetch or replace profiles independently.

## 8. Firewall, DNS, and loop prevention

Responsibilities:

- TUN creation: helper.
- TUN descriptor ownership: helper creates, adapter holds, Mihomo inherits.
- Interface configuration: helper.
- Routing: helper installs Obsidian-owned routes; Mihomo auto-route disabled.
- nftables: daemon.
- DNS: Mihomo performs resolution according to generated config; Obsidian configures resolvers. Obsidian DNS hijack and firewall rules control which traffic may use DNS.
- Proxy outbound connections: Mihomo.
- Loop prevention: Obsidian routes and UID rules ensure Mihomo's own traffic uses the main table. Mihomo runs as an unprivileged user and cannot set `SO_MARK`. Obsidian's UID-based policy rule is authoritative.
- Failure cleanup: adapter and helper.

Proxy traffic must not bypass Obsidian firewall policy. nftables rules are applied before packets reach TUN. The TUN path has no per-application identity; `AuthorizeTun` remains a fail-closed defense-in-depth check where applicable.

## 9. Migration and deletion map

Keep now:

- `crates/obsidian-common` IPC and helper protocol types.
- `crates/obsidian-core` daemon, helper, nftables, identity, authorization.
- `crates/obsidian-engine` binary entry point, socket server, process hardening, `ProfileManager`, profile, subscription, validation code.
- Engine supervisor in the daemon, adapted to supervise the adapter.

Add:

- Mihomo child-process supervisor in the adapter.
- Mihomo configuration generator.
- Mihomo controller client using the private Unix socket.
- TUN descriptor duplication and inheritance logic.

Delete only after replacement verification:

- Custom proxy connectors under `crates/obsidian-engine/src/proxy/`.
- Custom routing engine implementation in `crates/obsidian-engine/src/routing.rs` if Mihomo routing replaces it.
- Custom DNS resolver in `crates/obsidian-engine/src/dns.rs` if Mihomo DNS replaces it.
- Custom TUN datapath in `crates/obsidian-engine/src/tun.rs` and `netstack.rs`.
- Inbound listeners in `crates/obsidian-engine/src/inbound.rs` if Mihomo handles listeners.
- Helper authorization calls that become unused, after confirming no callers.

Do not delete `obsidian-engine` yet. The binary name may remain `obsidian-engine` for compatibility; internal modules can be renamed to adapter in a later cleanup.

## 10. Licensing and distribution findings

- The pinned v1.19.36 tag is GPL-3.0. The exact license associated with the immutable source commit being distributed is GPL-3.0, taken from the LICENSE file in the tagged source at commit `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`.
- The repository's current default branch has a different LICENSE file. Do not describe it as a different project or use its license to characterize the pinned release.
- Obsidian is proprietary. Do not assume that shipping a separate GPL binary alongside Obsidian is acceptable. Qualified legal review is required before release or distribution.
- Legal review is a mandatory distribution and release gate.
- An internal technical proof of concept using an unmodified separately executed Mihomo binary is not blocked by this gate.
- Do not copy or vendor upstream source code.
- Distribution requirements to resolve with legal:
  - Exact version, tag, and commit recorded.
  - Binary checksum recorded.
  - Corresponding source availability for the exact binary.
  - License file and third-party dependency licenses included.
  - Required notices and source-offer obligations.
- Do not copy or vendor Mihomo or Clash Verge Rev source into Obsidian. Use the binary only.
- Clash Verge Rev code must not be reused. It is GPL-3.0 and Tauri-dependent.

## 11. GitHub-hosted proof-of-concept test plan

All validation runs on the existing single Fedora 45 privileged container. No local validation. If a required TUN or privileged test cannot execute there, report BLOCKED. Do not test locally.

Split the initial technical validation into independent stages:

Stage A: Start and stop the unprivileged Mihomo sidecar.

Stage B: Securely communicate with its Unix controller.

Stage C: Load and validate an actual configuration.

Stage D: Transfer a TUN descriptor from the Obsidian helper.

Stage E: Prove real IPv4 and IPv6 TCP/UDP packet forwarding.

Stage F: Prove firewall enforcement and cleanup after crashes.

PoC steps:

1. Build Obsidian daemon, helper, and adapter.
2. Download and verify the pinned Mihomo binary by checksum.
3. Start daemon and helper.
4. Apply a profile with TUN enabled.
5. Verify helper creates TUN and returns a descriptor.
6. Verify adapter duplicates descriptor to the fixed number without `FD_CLOEXEC`.
7. Verify Mihomo starts and reports the interface name from `TUNGETIFF`.
8. Verify Mihomo `CapEff` is zero.
9. Verify controller socket mode is `0600` and no TCP controller is listening.
10. Run TCP and UDP proxy traffic through the TUN to a test service.
11. Test Shadowsocks, VLESS, and VMess independently.
12. Test IPv4 and IPv6.
13. Test DNS resolution and leak prevention.
14. Verify Obsidian nftables rules remain present.
15. Kill Mihomo and verify adapter restarts it and traffic recovers.
16. Kill adapter and verify daemon restarts it and TUN resources are cleaned up.
17. Verify no stale TUN interface or route remains after cleanup.

## 12. Acceptance criteria

- Mihomo starts and stops under the adapter.
- The controller socket is private, owned by the adapter, and not TCP-accessible.
- Actual TCP and UDP proxy traffic works.
- Shadowsocks, VLESS, and VMess work independently.
- IPv4 and IPv6 work.
- DNS works and does not leak.
- Actual TUN packet forwarding works through the passed descriptor.
- The unprivileged Mihomo process has no `CAP_NET_ADMIN`.
- Obsidian firewall enforcement remains intact.
- Routes and TUN resources are cleaned up after crashes.
- CLI and daemon integration works.

## 13. Component pruning and Mihomo update ownership

Obsidian retains only networking capabilities and genuinely useful functionality. All unnecessary Clash Verge application infrastructure is removed.

Removed:

- Clash Verge self-updating.
- Mihomo downloading and updating mechanisms owned by Clash Verge.
- Application update checks.
- Update notifications.
- Version checking and desktop release management.
- Tauri and desktop runtime.
- Frontend and GUI.
- Window management.
- System tray.
- Desktop autostart.
- Deep links.
- GUI settings and UI state.
- Desktop notifications.
- Clash Verge-specific privileged services.
- Unnecessary application logging infrastructure.
- Unnecessary background tasks.
- Unnecessary dependencies.
- Features that duplicate existing Obsidian functionality.

A feature is not retained merely because it exists upstream.

Retained components and justification:

- Mihomo networking functionality: required proxy engine.
- Required configuration handling: required to run Mihomo.
- Required profile and subscription capabilities: Obsidian owns these; Mihomo YAML is canonical source.
- Proxy groups and node selection: required user-facing networking feature.
- Latency testing: required diagnostics.
- DNS and routing functionality: required networking feature.
- Required TUN functionality: required for system-wide proxy.
- Small independently justified supporting components.

Prefer existing Obsidian implementations when they already provide the required functionality. Do not introduce duplicate management systems.

Mihomo update ownership:

- Mihomo remains version-pinned.
- Updates are controlled by Obsidian.
- No Clash Verge automatic Mihomo download, replacement, or update mechanisms.
- Mihomo upgrades follow Obsidian's own tested release and RPM packaging process.
- No independent updater or background downloader.

Code and licensing:

- Do not copy or vendor GPL-licensed Clash Verge source into the proprietary Obsidian codebase without an explicit legal decision.
- Reimplement required functionality independently or use appropriately licensed components.
- Preserve all applicable upstream notices and comply with the licenses of distributed components.
- The resulting product must not behave like Clash Verge with its GUI hidden. It must be an independently managed Obsidian Linux networking component, with Mihomo providing the networking engine and Obsidian owning the application experience.
- The final implementation should be substantially simpler than carrying the original Clash Verge application. Remove unnecessary code rather than hiding or retaining it.

## 14. Exact first technical proof-of-concept batch

Batch 1 (first technical PoC) covers Stage A and Stage B only:

- Stage A: start and stop the unprivileged Mihomo sidecar.
- Stage B: securely communicate with its Unix controller.

Steps:

1. Build the adapter skeleton and Mihomo child-process supervisor.
2. Download and verify the pinned Mihomo binary by checksum.
3. Start Mihomo as an unprivileged child with `no_new_privs` and empty capabilities.
4. Verify `/proc/<pid>/status` shows `CapEff: 0000000000000000`.
5. Create the private controller Unix socket with mode `0600` and directory mode `0700`.
6. Send a controller request over the Unix socket and receive a response.
7. Verify no TCP controller listener exists.
8. Stop Mihomo cleanly and verify no stale process remains.

No TUN, proxy traffic, protocol, DNS, or firewall testing is in this batch. Those are later batches.

## 15. Blockers

- Legal review of distributing a GPL Mihomo binary with proprietary Obsidian.
- Verification of descriptor inheritance and non-blocking behavior.
- Verification that Obsidian-owned routes work with Mihomo `auto-route: false`.
- Resolution of partial operations: global `ProxySelect`, `RoutingTest`, and `DnsCache` listing.
- Packaging and supply-chain integration for the pinned Mihomo binary.
- Removal of broad clippy allows and unsigned RPM issue remain separate tasks.