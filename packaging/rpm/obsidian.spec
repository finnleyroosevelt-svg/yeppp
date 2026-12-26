Name:           obsidian
Version:        0.1.0
Release:        1%{?dist}
Summary:        Obsidian Linux Core application firewall daemon and CLI
License:        Proprietary
URL:            https://github.com/augmented-meringue/Linux
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  rust >= 1.85
BuildRequires:  cargo
BuildRequires:  clang
BuildRequires:  llvm-devel
BuildRequires:  libbpf-devel
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig

Requires:       nftables
Requires:       firewalld
Requires:       mihomo
Requires:       systemd
Requires(pre):  shadow-utils

%description
Obsidian Linux Core is a fail-closed application firewall daemon with nftables
enforcement, eBPF attribution, Mihomo supervision, and an authenticated CLI.

%prep
%autosetup

%build
cargo build --release --locked

%install
install -Dm755 target/release/obsidiand %{buildroot}/%{_bindir}/obsidiand
install -Dm755 target/release/obsidianctl %{buildroot}/%{_bindir}/obsidianctl
install -Dm644 packaging/systemd/obsidian.service %{buildroot}/%{_unitdir}/obsidian.service
install -Dm644 packaging/systemd/mihomo-obsidian.service %{buildroot}/%{_unitdir}/mihomo-obsidian.service
install -Dm644 packaging/tmpfiles/obsidian.conf %{buildroot}/%{_tmpfilesdir}/obsidian.conf
install -Dm644 packaging/config/obsidian.toml.example %{buildroot}/%{_sysconfdir}/obsidian/obsidian.toml.example
install -Dm644 packaging/selinux/obsidian.te %{buildroot}/%{_datadir}/obsidian/selinux/obsidian.te

%pre
getent group obsidian >/dev/null || groupadd -r obsidian
getent passwd obsidian >/dev/null || useradd -r -g obsidian -d /var/lib/obsidian -s /sbin/nologin obsidian
getent group mihomo >/dev/null || groupadd -r mihomo
getent passwd mihomo >/dev/null || useradd -r -g mihomo -d /var/lib/mihomo -s /sbin/nologin mihomo

%post
systemd-tmpfiles --create /usr/lib/tmpfiles.d/obsidian.conf || :
%systemd_post obsidian.service

%preun
%systemd_preun obsidian.service

%postun
%systemd_postun_with_restart obsidian.service

%files
%license LICENSE
%{_bindir}/obsidiand
%{_bindir}/obsidianctl
%{_unitdir}/obsidian.service
%{_unitdir}/mihomo-obsidian.service
%{_tmpfilesdir}/obsidian.conf
%config(noreplace) %{_sysconfdir}/obsidian/obsidian.toml.example
%{_datadir}/obsidian/selinux/obsidian.te

%changelog
* Sun Dec 27 2026 Obsidian <obsidian@example.com> - 0.1.0-1
- Initial Fedora release
