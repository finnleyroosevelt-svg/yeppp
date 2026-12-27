# Obsidian Linux Core

Fail-closed application firewall for Fedora Linux (44/45).

## Components

- `obsidiand` - Rust daemon (systemd service): policy, nftables, eBPF attribution, Mihomo supervision, IPC.
- `obsidianctl` - CLI communicating over authenticated Unix socket.

## Build

```
cargo build --release
```

## Test

```
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

## Packaging

RPM spec: `packaging/rpm/obsidian.spec`.

## Security

SELinux must remain enforcing. Firewalld remains supported. Unknown traffic is denied by default.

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
obsidianctl mihomo status
obsidianctl mihomo health
obsidianctl mihomo groups
obsidianctl mihomo providers
obsidianctl mihomo dns
obsidianctl mihomo tun
```

## Mihomo

Mihomo capability inventory: see docs/mihomo-capability-inventory.md.
