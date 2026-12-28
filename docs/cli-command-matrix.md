# Obsidian Linux CLI command matrix

This document maps product capabilities to the Rust Core, daemon operations and
CLI commands in the `linux-core-release-candidate` branch. Unsupported
capabilities are marked `unsupported`; no placeholder success is claimed.

Shared implementation:
- Protocol and request/response types: `crates/obsidian-common/src/policy.rs`
- IPC framing and peer credentials: `crates/obsidian-common/src/ipc.rs`
- Daemon authority and operations: `crates/obsidian-core/src/daemon.rs`
- Privileged helper: `crates/obsidian-core/src/helper.rs`
- Native engine: `crates/obsidian-engine/src/engine.rs`
- CLI: `crates/obsidianctl/src/main.rs`

The CLI is a thin client. Every mutating operation is sent to the daemon over
the versioned Unix-socket IPC protocol.

Status legend:
- `implemented`: a real daemon operation exists and the CLI calls it.
- `partial`: the operation exists, but has documented limits.
- `unsupported`: no real operation exists.

## System and status

| Product feature | Daemon operation | CLI command |
|---|---|---|
| Daemon status | `IpcRequest::Status` | `obsidianctl status` |
| Daemon health | `IpcRequest::Health` | `obsidianctl health` |
| Daemon version | `IpcRequest::Version` | `obsidianctl version` |
| Diagnostics | `IpcRequest::Diagnostics` | `obsidianctl diagnostics` |
| Logs | `IpcRequest::Logs` | `obsidianctl logs` |
| Event list | `IpcRequest::Events` | `obsidianctl events` |
| Event follow | `IpcRequest::EventsFollow` | `obsidianctl events --follow` |
| Recovery | `IpcRequest::Recovery` | `obsidianctl recovery` |

## Application management and firewall

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List applications | `IpcRequest::AppsList` | `obsidianctl apps` |
| Refresh applications | `IpcRequest::AppsRefresh` | `obsidianctl apps-refresh` |
| Show application | `IpcRequest::AppShow` | `obsidianctl app-show <pid>` |
| Identify process | `IpcRequest::AppIdentify` | `obsidianctl app-identify <pid>` |
| Firewall status | `IpcRequest::FirewallStatus` | `obsidianctl firewall` |
| Reload firewall | `IpcRequest::FirewallReload` | `obsidianctl firewall-reload` |
| Reconcile firewall | `IpcRequest::FirewallReconcile` | `obsidianctl firewall-reconcile` |
| Enforcement status | `IpcRequest::EnforcementStatus` | `obsidianctl enforcement` |

## Policies

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List policies | `IpcRequest::RulesList` | `obsidianctl rules list` |
| Show policy | `IpcRequest::RulesShow` | `obsidianctl rules show <id>` |
| Add policy | `IpcRequest::RulesAdd` | `obsidianctl rules add ...` |
| Update policy | `IpcRequest::RulesUpdate` | `obsidianctl rules update <id> ...` |
| Enable policy | `IpcRequest::RulesEnable` | `obsidianctl rules enable <id>` |
| Disable policy | `IpcRequest::RulesDisable` | `obsidianctl rules disable <id>` |
| Delete policy | `IpcRequest::RulesDelete` | `obsidianctl rules delete <id>` |
| Validate one policy | `IpcRequest::RulesShow` + `IpcRequest::RulesValidate` | `obsidianctl policy-validate <id>` |
| Validate all policies | `IpcRequest::RulesValidateAll` | `obsidianctl policy-validate` |

## Pending decisions

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List pending | `IpcRequest::PendingList` | `obsidianctl pending list` |
| Show pending | `IpcRequest::PendingShow` | `obsidianctl pending show <id>` |
| Allow pending | `IpcRequest::PendingAllow` | `obsidianctl pending allow <id>` |
| Deny pending | `IpcRequest::PendingDeny` | `obsidianctl pending deny <id>` |

## Profiles and subscriptions

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List profiles | `IpcRequest::ProfileList` | `obsidianctl profile list` |
| Show profile | `IpcRequest::ProfileShow` | `obsidianctl profile show <id>` |
| Import profile | `IpcRequest::ProfileImport` | `obsidianctl profile import <name> <file>` |
| Import subscription | `IpcRequest::ProfileImportUrl` | `obsidianctl profile import-url <name> <url>` |
| Export profile | `IpcRequest::ProfileExport` | `obsidianctl profile export <id>` |
| Use profile | `IpcRequest::ProfileUse` | `obsidianctl profile use <id>` |
| Update profile | `IpcRequest::ProfileUpdate` | `obsidianctl profile update <id>` |
| Delete profile | `IpcRequest::ProfileDelete` | `obsidianctl profile delete <id>` |
| Validate profile file | `IpcRequest::ProfileValidate` | `obsidianctl profile-validate <file>` |
| List subscriptions | `IpcRequest::ProfileList` (filtered) | `obsidianctl subscriptions list` |
| Subscription show | `IpcRequest::ProfileShow` | `obsidianctl subscriptions show <id>` |
| Refresh subscription | `IpcRequest::ProfileUpdate` | `obsidianctl subscriptions refresh <id>` |
| Remove subscription | `IpcRequest::ProfileDelete` | `obsidianctl subscriptions remove <id>` |
| Subscription status | `IpcRequest::ProfileList` (filtered) | `obsidianctl subscriptions status` |

## Proxy servers and groups

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List proxies | `IpcRequest::ProxyList` | `obsidianctl proxy list` |
| Select proxy | `IpcRequest::ProxySelect` | `obsidianctl proxy select <proxy>` |
| Test proxy | `IpcRequest::ProxyTest` | `obsidianctl proxy test <proxy>` |
| Proxy latency | `IpcRequest::ProxyLatency` | `obsidianctl proxy latency <proxy>` |
| List proxy groups | `IpcRequest::ProxyGroupList` | `obsidianctl proxy group-list` |
| Show proxy group | `IpcRequest::ProxyGroupShow` | `obsidianctl proxy group-show <group>` |
| Select proxy in group | `IpcRequest::ProxyGroupSelect` | `obsidianctl proxy group-select <group> <proxy>` |
| Test proxy group | `IpcRequest::ProxyGroupTest` | `obsidianctl proxy group-test <group>` |

## Routing

| Product feature | Daemon operation | CLI command |
|---|---|---|
| List routing rules | `IpcRequest::RoutingRulesList` | `obsidianctl routing` |
| Test routing | `IpcRequest::RoutingTest` | `obsidianctl routing-test <destination>` |
| Validate routing | `IpcRequest::RoutingValidate` | `obsidianctl routing-validate` |

## DNS

| Product feature | Daemon operation | CLI command |
|---|---|---|
| DNS status | `IpcRequest::DnsStatus` | `obsidianctl dns` |
| DNS cache | `IpcRequest::DnsCache` | `obsidianctl dns-cache` |
| Clear DNS cache | `IpcRequest::DnsCacheClear` | `obsidianctl dns-cache-clear` |
| DNS test | `IpcRequest::DnsTest` | `obsidianctl dns-test <domain>` |

## Engine, TUN and providers

| Product feature | Daemon operation | CLI command |
|---|---|---|
| Network status | `IpcRequest::NetworkStatus` | `obsidianctl network status` |
| Start network | `IpcRequest::NetworkStart` | `obsidianctl network start` |
| Stop network | `IpcRequest::NetworkStop` | `obsidianctl network stop` |
| Restart network | `IpcRequest::NetworkRestart` | `obsidianctl network restart` |
| TUN status | `IpcRequest::TunStatus` | `obsidianctl tun` |
| List providers | `IpcRequest::ProviderList` | `obsidianctl provider list` |
| Update provider | `IpcRequest::ProviderUpdate` | `obsidianctl provider update <name>` |
| Connection diagnostics | `IpcRequest::ConnectionDiagnostics` | `obsidianctl connection-diagnostics` |
| Engine diagnostics | `IpcRequest::EngineDiagnostics` | `obsidianctl engine-diagnostics` |
| Compatibility | `IpcRequest::EngineCompatibility` | `obsidianctl compatibility` |

## Configuration

| Product feature | Daemon operation | CLI command |
|---|---|---|
| Show configuration | `IpcRequest::ConfigShow` | `obsidianctl config` |
| Validate configuration | `IpcRequest::ConfigValidate` | `obsidianctl config-validate` |
| Configuration path | `IpcRequest::ConfigPath` | `obsidianctl config-path` |

## Mihomo

| Product feature | Daemon operation | CLI command |
|---|---|---|
| Mihomo status | `IpcRequest::MihomoStatus` | `obsidianctl mihomo status` |
| Mihomo start | `IpcRequest::MihomoStart` | `obsidianctl mihomo start` |
| Mihomo stop | `IpcRequest::MihomoStop` | `obsidianctl mihomo stop` |
| Mihomo restart | `IpcRequest::MihomoRestart` | `obsidianctl mihomo restart` |
| Mihomo validate | `IpcRequest::MihomoValidate` | `obsidianctl mihomo validate` |
| Mihomo version | `IpcRequest::MihomoVersion` | `obsidianctl mihomo version` |
| Mihomo health | `IpcRequest::MihomoHealth` | `obsidianctl mihomo health` |
| Mihomo proxy groups | `IpcRequest::MihomoProxyGroups` | `obsidianctl mihomo groups` |
| Mihomo proxy select | `IpcRequest::MihomoProxySelect` | `obsidianctl mihomo select ...` |
| Mihomo providers | `IpcRequest::MihomoProviders` | `obsidianctl mihomo providers` |
| Mihomo provider update | `IpcRequest::MihomoProviderUpdate` | `obsidianctl mihomo provider-update ...` |
| Mihomo DNS | `IpcRequest::MihomoDns` | `obsidianctl mihomo dns` |
| Mihomo TUN | `IpcRequest::MihomoTun` | `obsidianctl mihomo tun` |

## Notes

- `obsidianctl rules validate` is not a separate command; use `policy-validate`.
- All commands support `--json` where implemented.
- Unsupported operations are not listed as implemented.
