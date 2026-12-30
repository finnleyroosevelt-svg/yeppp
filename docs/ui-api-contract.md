# Obsidian Linux UI API contract

The future UI uses the same typed Core/daemon operations as the CLI. All
requests are sent over the versioned Unix-socket IPC protocol defined in
`crates/obsidian-common/src/policy.rs` and framed by
`crates/obsidian-common/src/ipc.rs`. The existing React/Tauri UI is not part of
this repository and was not modified.

## Transport and framing

- Socket path: `/run/obsidian/obsidian.sock` by default; override with
  `--socket <path>`.
- Framing: a 4-byte big-endian length followed by a JSON-encoded message. The
  maximum payload is `MAX_FRAME_SIZE` (1 MiB); oversized declared lengths are
  rejected and close the connection.
- Requests and responses use the same frame format. `decode_frame` requires
  exact frame length (no trailing bytes).
- A connection supports multiple sequential requests and responses until the
  client closes it. The CLI opens one connection per operation; that is not a
  protocol requirement.
- `IpcRequest::EventsFollow { since }` is a server-side stream on the same
  connection: the daemon writes repeated `IpcResponse::Events(Vec<...>)` frames
  (only when non-empty) as new events arrive, with the stream advancing `since`
  to the last delivered timestamp. A malformed JSON request receives
  `Error { code: "BAD_REQUEST" }` and the connection remains usable.
- Peer credentials (`SO_PEERCRED`) are read by the daemon from the kernel for
  every connection. The daemon cross-checks the claimed uid against procfs
  before authorizing administrative operations.

## Authorization

- Read-only status, health, version, diagnostics, lists, routing/DNS/proxy
  tests, compatibility and configuration reads are available to a local peer.
- Mutating operations require an admin peer verified by the daemon:
  rules add/update/enable/disable/delete, pending allow/deny, firewall
  reload/reconcile, shutdown, network start/stop/restart, profile
  import/import-url/use/update/delete, proxy/group select, provider update.
- Admin authorization accepts root after a `/proc` uid cross-check, or a
  non-root peer for which `pkcheck --action-id org.obsidian.firewall.modify`
  succeeds. If `pkcheck` is unavailable or fails, the request fails closed with
  `Error { code: "UNAUTHORIZED", ... }`.
- The daemon is the only authority. The UI must not touch nftables, BPF maps,
  SQLite or engine internals directly.

## Error behavior

- Every request returns either a success variant or `IpcResponse::Error {
  code, message }`.
- Validation requests return `IpcResponse::Validation { valid, message }`.
- Missing entities return `Error { code: "NOT_FOUND", ... }`.
- Unauthorized peers receive `Error { code: "UNAUTHORIZED", ... }`.
- Invalid JSON returns `Error { code: "BAD_REQUEST", ... }`.
- Engine failures are reported as `Error { code: "ENGINE", ... }`; profile
  import/apply failures may use `IMPORT`, `APPLY`, `ACTIVATE`, `UPDATE`,
  `DELETE`, `PROFILE_STORE`, or `SUBSCRIPTION` from the networking adapter/Mihomo.
- All error paths are explicit; unsupported profile directives are rejected
  during validation/import and never silently ignored.

## Daemon request catalog

The following `IpcRequest` variants are supported. Field names match the Rust
types.

### System and status
- `Hello { client_version }` -> `Ok` (handshake only; `Version` returns the daemon version)
- `Status` -> `Status`
- `Version` -> `Version`
- `Health` -> `Health`
- `Diagnostics` -> `Diagnostics`
- `Logs { lines }` -> `Logs`
- `Events { since, limit }` -> `Events`
- `EventsFollow { since }` -> repeated `Events` frames on the same connection
- `Recovery` -> `Recovery`

### Application management
- `AppsList` -> `Apps`
- `AppsRefresh` -> `Ok`
- `AppShow { pid }` -> `App`
- `AppIdentify { pid }` -> `App`

### Firewall and policies
- `FirewallStatus` -> `FirewallStatus`
- `FirewallReload` -> `Ok`
- `FirewallReconcile` -> `Ok`
- `EnforcementStatus` -> `EnforcementStatus`
- `RulesList { filter }` -> `Rules`
- `RulesShow { id }` -> `Rule`
- `RulesAdd { rule }` -> `Rule`
- `RulesUpdate { id, update }` -> `Rule`
- `RulesEnable { id }` -> `Rule`
- `RulesDisable { id }` -> `Rule`
- `RulesDelete { id }` -> `Ok`
- `RulesValidate { rule }` -> `Validation`
- `RulesValidateAll` -> `Validation`
- `PendingList` -> `Pending`
- `PendingShow { id }` -> `PendingOne`
- `PendingAllow { id, duration, scope }` -> `PendingOne`
- `PendingDeny { id, duration }` -> `PendingOne`

### Configuration
- `ConfigShow` -> `Config`
- `ConfigValidate` -> `Validation`
- `ConfigPath` -> `ConfigPath`

### Engine and network
- `NetworkStatus` -> `NetworkStatus`
- `NetworkStart` -> `Ok`
- `NetworkStop` -> `Ok`
- `NetworkRestart` -> `Ok`
- `ProfileList` -> `ProfileList`
- `ProfileImport { name, content }` -> `Profile`
- `ProfileImportUrl { name, url }` -> `Profile`
- `ProfileExport { id }` -> `ProfileContent`
- `ProfileShow { id }` -> `Profile`
- `ProfileUse { id }` -> `Ok`
- `ProfileUpdate { id }` -> `Ok`
- `ProfileDelete { id }` -> `Ok`
- `ProfileValidate { content }` -> `Validation`
- `ProxyList` -> `ProxyList`
- `ProxySelect { group, proxy }` -> `Ok` (group-specific selection, maps to Mihomo PUT /proxies/{group})
- `ProxyTest { proxy, url }` -> `ProxyTest`
- `ProxyLatency { proxy, url }` -> `ProxyTest`
- `ProxyGroupList` -> `ProxyGroups` (engine group list)
- `ProxyGroupSelect { group, proxy }` -> `Ok`
- `ProxyGroupShow { group }` -> `ProxyGroup`
- `ProxyGroupTest { group, url }` -> `ProxyTest`
- `RoutingRulesList` -> `RoutingRules`
- `RoutingTest { destination }` -> `RoutingDecision` (real TCP probe through active TUN; `UNSUPPORTED` without TUN, `NO_TRAFFIC` if not observable)
- `RoutingValidate` -> `Validation` (authoritative mihomo -t on active config)
- `ProviderList` -> `ProviderList` (engine)
- `ProviderUpdate { name }` -> `Ok`
- `DnsStatus` -> `DnsStatus` (profile DNS status; runtime listener is internal)
- `DnsCacheClear` -> `Ok`
- `DnsTest { domain }` -> `DnsTest` (A and AAAA answers through Mihomo DNS)
- `TunStatus` -> `TunStatus` (engine TUN status)
- `ConnectionDiagnostics` -> `ConnectionDiagnostics`
- `EngineDiagnostics` -> `EngineDiagnostics`
- `EngineCompatibility` -> `Compatibility`
- `Shutdown` -> `Ok`

## Compatibility notes for existing UI clients

The wire format remains length-prefixed JSON with tagged enum variants and
`API_VERSION` in `crates/obsidian-common`. The following response/stream
changes affect clients built against older candidate snapshots:

- `Hello` now returns `Ok`; use `Version` to obtain the daemon version string.
- `EventsFollow` streams buffered `Events` response frames instead of returning
  an `EventStreamToken`, and supports multiple requests per connection.
- Engine responses were renamed from legacy runtime-prefixed names to neutral
  names: `ProxyGroupList -> ProxyGroups`, `ProviderList -> ProviderList`,
  `DnsStatus -> DnsStatus`, `TunStatus -> TunStatus`. Old runtime-prefixed
  serialized variant names are no longer accepted or emitted; clients must
  update their deserializers to the neutral variant names.
- `ProfileUpdate` returns `Ok`, not `Profile`; follow with `ProfileShow` to
  read updated metadata.
- `ConfigValidate` returns `Validation { valid, message }` and does not mutate
  configuration.

## Adapter IPC

The daemon communicates with `obsidian-adapter` using `EngineRequest` and
`EngineResponse` from the same policy module. The UI does not call adapter IPC
directly; it uses the daemon operations above. Adapter operations include
profile import/export/show/use/update/delete/validate, proxy list/select/test/
latency, proxy groups list/show/select/test, routing rules list/test/validate,
provider list/update, DNS status/cache clear/test, TUN status, connection and
engine diagnostics, compatibility, status, diagnostics and shutdown. The
adapter Unix socket is `0600` and checks the supervising daemon's `SO_PEERCRED`
uid and PID on every connection. `DnsCache` enumeration is removed (unsupported
by the pinned Mihomo controller); `DnsCacheClear` maps to Mihomo cache flush.
The adapter owns no proxy, DNS, routing or packet-processing implementation;
authorized operations map to private Unix-controller calls on Mihomo.

## Notes for UI implementers

- Do not infer application identity from process name or UID; use
  daemon-provided `AppIdentity`.
- Treat `EnforcementStatus.mode` as authoritative: `uid-only-explicit`,
  `full-per-app` or `blocked-per-app`.
- Validation responses may include useful field-level messages in `message`.
- Secrets are never returned in diagnostics or JSON output; subscription URLs
  are redacted to `scheme://host/<redacted>`.
