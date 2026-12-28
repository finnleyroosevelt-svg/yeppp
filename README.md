# Obsidian Linux Core

Fail-closed application firewall for Fedora Linux (44/45).

## Components

- `obsidiand` - Rust daemon (systemd service): policy, nftables, eBPF attribution, IPC, and the narrow privileged helper for TUN setup and inbound authorization.
- `obsidian-engine` - Original native Rust networking engine (VMess, VLESS, Shadowsocks, profiles, subscriptions, providers, groups, routing, DNS, TUN). Runs without networking capabilities; the daemon holds the capabilities.
- `obsidianctl` - CLI communicating over authenticated Unix socket.


## Build

```
cargo build --release
```

## Test

Not yet compiled or verified in this source phase. On a machine with the
Rust, C/BPF, and SELinux/RPM build tools, run:

```
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

## Daemon configuration

`/etc/obsidian/obsidian.toml` is parsed strictly (unknown keys fail startup):

```toml
socket = "/run/obsidian/obsidian.sock"
data = "/var/lib/obsidian/obsidian.db"
log_level = "info"

[firewall]
default_deny = true   # false is rejected (fail-closed only)
ipv6 = true           # false is rejected

[identity]
resolve_sha256 = false
```
Optional keys override engine/BPF paths: `engine_bin`,
`engine_socket`, `engine_data`, `bpf_object`.
CLI flags take precedence over the file.

## Packaging

RPM spec: `packaging/rpm/obsidian.spec`. The SELinux policy splits the daemon
(`obsidian_t`, holds `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, `CAP_PERFMON`)
from the networking engine (`obsidian_engine_t`, no network administration or
raw socket capability). eBPF identity enforcement is defense in depth; if the
BPF object cannot be attached, the nftables default-drop policy remains active
and the daemon logs that identity refinement is unavailable.

## Security

SELinux must remain enforcing. Unknown traffic is denied by default. The
engine runs unprivileged: the daemon creates the TUN device and configures
routes through a helper socket authenticated with SO_PEERCRED, and the engine
drops all capabilities at startup. Local proxy inbounds ask the Core for an
authorization decision and fail closed.

## Compatibility

See `docs/compatibility.md` and `obsidianctl compatibility` for the honest
compatibility matrix (full / partial / unsupported). Unsupported YAML
directives are rejected with explicit errors and are never silently ignored.

## CLI overview

```
obsidianctl status
obsidianctl health
obsidianctl diagnostics
obsidianctl firewall
obsidianctl enforcement
obsidianctl apps
obsidianctl app-identify --pid <PID>
obsidianctl rules list
obsidianctl rules add --name <name> --action allow|deny
obsidianctl pending list
obsidianctl pending allow <id>
obsidianctl pending deny <id>
obsidianctl events --limit 50
obsidianctl config
obsidianctl logs --lines 50
obsidianctl recovery
obsidianctl network status|start|stop|restart
obsidianctl profile list|import|import-url|export|show|use|update|delete
obsidianctl proxy list|select|group-list|group-select
obsidianctl routing
obsidianctl provider list|update
obsidianctl dns
obsidianctl tun
obsidianctl connection-diagnostics
obsidianctl engine-diagnostics
obsidianctl compatibility
```

## Firewalld

Obsidian observes firewalld state in diagnostics but does not automatically
reconcile firewalld reloads. Its own table (`inet obsidian`) is rebuilt from
stored rules on daemon start and on every rule mutation.

## Linux core

The Linux implementation lives in `crates/obsidian-*` and is controlled by
`obsidianctl` through the daemon socket. See:

- `docs/cli-command-matrix.md`
- `docs/ui-api-contract.md`
- `docs/compatibility.md`
