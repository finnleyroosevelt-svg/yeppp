# Obsidian Linux UI API contract

The future UI uses the same typed Core/daemon operations as the CLI. All
requests are sent over the versioned Unix-socket IPC protocol defined in
`crates/obsidian-common/src/policy.rs` and framed by
`crates/obsidian-common/src/ipc.rs`.

## Transport and framing

- Socket path: `/run/obsidian/obsidian.sock` by default.
- One request per connection; response is a single serialized `IpcResponse`.
- Framing uses length-prefixed messages.
- Peer credentials (`SO_PEERCRED`) are checked by the daemon for privileged
  operations.

## Authorization

- Read-only status, diagnostics, lists and tests require an authenticated local
  peer.
- Mutating operations (rules, firewall, engine start/stop, config validation
  does not mutate) require an admin peer.
- The daemon is the only authority. The UI must not touch nftables, BPF maps,
  SQLite or engine internals directly.

## Error behavior

- Every request returns either a success variant or `IpcResponse::Error {
  code, message }`.
- Validation requests return `IpcResponse::Validation { valid, message }`.
- Missing entities return `Error { code: "NOT_FOUND", ... }`.
- Unauthorized peers receive `Error { code: "UNAUTHORIZED", ... }`.
- Engine failures are reported as `Error { code: "ENGINE", ... }`.

## Daemon request catalog

The following `IpcRequest` variants are supported. Field names match the Rust
types.

### System and status
- `Hello { client_version }` -> `Version`
- `Status` -> `Status`
- `Version` -> `Version`
- `Health` -> `Health`
- `Diagnostics` -> `Diagnostics`
- `Logs { lines }` -> `Logs`
- `Events { since, limit }` -> `Events`
- `EventsFollow { since }` -> `EventStreamToken`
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

### Mihomo
- `MihomoStatus` -> `Mihomo`
- `MihomoStart` -> `Ok`
- `MihomoStop` -> `Ok`
- `MihomoRestart` -> `Ok`
- `MihomoValidate` -> `MihomoValidation`
- `MihomoVersion` -> `MihomoVersion`
- `MihomoHealth` -> `MihomoHealth`
- `MihomoProxyGroups` -> `MihomoProxyGroups`
- `MihomoProxySelect { group, proxy }` -> `Ok`
- `MihomoProviders` -> `MihomoProviders`
- `MihomoProviderUpdate { name }` -> `Ok`
- `MihomoDns` -> `MihomoDns`
- `MihomoTun` -> `MihomoTun`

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
- `ProfileUpdate { id }` -> `Profile`
- `ProfileDelete { id }` -> `Ok`
- `ProfileValidate { content }` -> `Validation`
- `ProxyList` -> `ProxyList`
- `ProxySelect { proxy }` -> `Ok`
- `ProxyTest { proxy, url }` -> `ProxyTest`
- `ProxyLatency { proxy, url }` -> `ProxyTest`
- `ProxyGroupList` -> `MihomoProxyGroups` (engine group list)
- `ProxyGroupSelect { group, proxy }` -> `Ok`
- `ProxyGroupShow { group }` -> `ProxyGroup`
- `ProxyGroupTest { group, url }` -> `ProxyTest`
- `RoutingRulesList` -> `RoutingRules`
- `RoutingTest { destination }` -> `RoutingDecision`
- `RoutingValidate` -> `Validation`
- `ProviderList` -> `ProviderList` (engine)
- `ProviderUpdate { name }` -> `Ok`
- `DnsStatus` -> `MihomoDns` (engine DNS status)
- `DnsCache` -> `DnsCache`
- `DnsCacheClear` -> `Ok`
- `DnsTest { domain }` -> `DnsTest`
- `TunStatus` -> `MihomoTun` (engine TUN status)
- `ConnectionDiagnostics` -> `ConnectionDiagnostics`
- `EngineDiagnostics` -> `EngineDiagnostics`
- `EngineCompatibility` -> `Compatibility`
- `Shutdown` -> `Ok`

## Engine IPC

The daemon communicates with the native engine using `EngineRequest` and
`EngineResponse` from the same policy module. The UI does not call engine IPC
directly; it uses the daemon operations above. Engine operations include profile
import/export/show/use/update/delete/validate, proxy list/select/test/latency,
proxy groups show/select/test, routing rules list/test/validate, provider list/
update, DNS status/cache/clear/test, TUN status, connection and engine
diagnostics, compatibility, status, diagnostics and shutdown.

## Notes for UI implementers

- Do not infer application identity from process name or UID; use daemon-provided
  `AppIdentity`.
- Treat `EnforcementStatus.mode` as authoritative: `uid-only-explicit`,
  `full-per-app` or `blocked-per-app`.
- Validation responses may include useful field-level messages in `message`.
- Secrets are never returned in diagnostics or JSON output.
