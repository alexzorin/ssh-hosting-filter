# SSH Hosting Filter

Drop new SSH connections from hosting and VPN ranges on selected public interfaces. Optionally require an Australian source address. The filter supports IPv4 and IPv6 on Debian 12 and 13 with systemd and nftables. A Proxmox host can use its public bridge. An LXC guest needs permission to manage nftables in its network namespace.

## Install or upgrade

Download the package matching `dpkg --print-architecture` from [GitHub Releases](https://github.com/alexzorin/ssh-hosting-filter/releases). If you also download `SHA256SUMS`, run `sha256sum --ignore-missing -c SHA256SUMS` in the download directory before installing.

```bash
sudo apt install "./ssh-hosting-filter_2.0.0_$(dpkg --print-architecture).deb"
```

**Upgrading a v1 script installation** takes just the package installation. The package takes over the scripts and units while preserving the live policy and settings. See [migration details](MIGRATION.md) for the backup location and other legacy setups.

**On a fresh host**, choose the public interface before activating the filter. Keep a working SSH session or console available, and verify access from a second session after activation.

```bash
sudo ssh-hosting-filter configure --public-interface eth0 --check
sudo ssh-hosting-filter configure --public-interface eth0
```

Repeat `--public-interface` for multiple interfaces. Use `--ssh-port` for a port other than TCP/22, `--allow-country AU` to require an Australian source, and `--exempt-hosting CIDR` for each hosting exemption. Omitted settings retain their current values. Supplying interface or exemption flags replaces that list.

The local configuration is `/etc/ssh-hosting-filter/config.json`. Clear the country restriction by setting `allow_country` to `null`, or clear the exemptions by setting `hosting_exemptions` to `[]`. Apply changes by starting `ssh-hosting-filter-refresh.service`. A hosting exemption applies only to the hosting check. The host firewall continues to govern traffic outside this filter’s drop rules.

## Operations

```bash
sudo ssh-hosting-filter status
systemctl list-timers ssh-hosting-filter-refresh.timer
sudo systemctl start ssh-hosting-filter-refresh.service
sudo journalctl -u ssh-hosting-filter-refresh.service -u ssh-hosting-filter-boot.service
```

The persistent timer fetches the [schema 1 feed](https://raw.githubusercontent.com/alexzorin/ssh-hosting-filter/generated/feed.json). Boot restores the last saved effective policy offline. A failed refresh leaves the last accepted rules available for boot. The journal records refresh failures.

`sudo apt remove ssh-hosting-filter` removes the live table and retains local settings and the saved policy. `sudo apt purge ssh-hosting-filter` also removes those files and the v1 archive.

## Publishing and releases

The existing feed workflow validates the upstream data before publishing to `generated`. A separate scheduled freshness check monitors the public feed. See [data attribution](DATA-LICENSES.md).

Stable version tags matching `Cargo.toml` and `debian/changelog` build Debian 12 packages natively for `amd64` and `arm64`. CI runs the unit tests and publishes both packages with `SHA256SUMS`. The [manual integration test](tests/integration.py) exercises live traffic and the v1 package handoff on a disposable Debian system. [Design](DESIGN.md)
