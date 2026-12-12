# SSH Hosting Filter

Drop new SSH connections from hosting and VPN ranges at the public interface. Optionally require an Australian source address. The filter supports IPv4 and IPv6 on Debian 12 and 13 with systemd and nftables. A Proxmox host can use its public bridge as the interface. A Debian LXC guest needs permission from the host to manage nftables in its own network namespace.

## Install

Install prerequisites with `sudo apt-get install systemd nftables python3 curl ca-certificates`. Confirm your public ingress interface and SSH port. If you administer the system over public SSH, check the source shown by `SSH_CONNECTION` against the feed and keep an existing session or console available until you have authenticated in a fresh session.

```bash
installer=$(mktemp) && curl -fsSL https://github.com/alexzorin/ssh-hosting-filter/releases/download/v1.0.1/install.sh -o "$installer" && sudo bash "$installer" --public-interface eth0
```

Use `--public-interface` once per public interface. Use `--ssh-port` for a port other than TCP/22, `--allow-country AU` to require an Australian source, and `--exempt-hosting CIDR` once per hosting exemption. Add `--check` to download and validate the feed and check the candidate with nftables before activation. Re-running a tagged installer preserves existing settings for omitted options. Repeated interface or exemption flags supply the complete replacement list for that setting.

For manual verification, download both assets into a fresh directory and compare the checksum before running the installer.

```bash
base=https://github.com/alexzorin/ssh-hosting-filter/releases/download/v1.0.1
curl -fsSLO "$base/install.sh" &&
curl -fsSLO "$base/install.sh.sha256" &&
sha256sum -c install.sh.sha256 &&
sudo bash install.sh --public-interface eth0
```

The root-owned configuration lives at `/etc/ssh-hosting-filter/config.json`. The example shows defaults apart from the required public interface.

```json
{
  "public_interfaces": ["eth0"],
  "ssh_port": 22,
  "allow_country": null,
  "hosting_exemptions": []
}
```

To clear the country restriction or exemptions, edit the local file with `sudoedit`, setting `allow_country` to `null` or `hosting_exemptions` to `[]`, then run `sudo systemctl start ssh-hosting-filter-refresh.service`.

The table `inet ssh_hosting_filter` hooks input at priority -10 with policy accept. It applies to new TCP connections on the configured interfaces and SSH port. The AU test comes first, followed by the hosting test. Hosting exemptions apply only to the hosting test. Existing host rules still govern traffic that passes these checks. Established connections, forwarded traffic, other ports, and traffic on interfaces outside the configured scope continue through the existing policy.

## Operations

```bash
sudo ssh-hosting-filter status
systemctl list-timers ssh-hosting-filter-refresh.timer
sudo journalctl -u ssh-hosting-filter-refresh.service -u ssh-hosting-filter-boot.service
sudo systemctl start ssh-hosting-filter-refresh.service
```

A persistent daily timer fetches the [schema 1 feed](https://raw.githubusercontent.com/alexzorin/ssh-hosting-filter/generated/feed.json). Script and unit upgrades use a deliberately selected tagged installer. Boot restore uses the last durable snapshot under `/var/lib/ssh-hosting-filter/` and works offline. The seven-day freshness check applies to downloads. A rejected refresh fails the unit and leaves the saved policy available for boot. Monitor the refresh unit for failures and the feed's `generated_at` externally so a disabled or stalled publisher still produces an alert. GitHub may disable public schedules after 60 days of repository inactivity. [GitHub schedule behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

Stop the timer and any in-flight service before rollback. Rollback restores the previous effective policy and keeps the desired local configuration for the next deliberate refresh.

```bash
sudo systemctl stop ssh-hosting-filter-refresh.timer ssh-hosting-filter-refresh.service
sudo ssh-hosting-filter rollback
sudo ssh-hosting-filter status
```

Start the timer again when ready for the configured policy to take effect. To uninstall, disable the units first and remove the project table while the updater is still installed.

```bash
sudo systemctl disable --now ssh-hosting-filter-refresh.timer ssh-hosting-filter-boot.service
sudo systemctl stop ssh-hosting-filter-refresh.service
sudo ssh-hosting-filter remove-table
sudo rm -f /etc/systemd/system/ssh-hosting-filter-{boot.service,refresh.service,refresh.timer}
sudo rm -f /usr/local/sbin/ssh-hosting-filter
sudo rm -r /usr/local/lib/ssh-hosting-filter
sudo systemctl daemon-reload
```

Keep the local config and snapshots if you plan to reinstall. To discard them, remove `/etc/ssh-hosting-filter` and `/var/lib/ssh-hosting-filter` after uninstall.

## Publishing and testing

The separate Check feed age workflow fails when the public snapshot is overdue or invalid. Enable GitHub Actions failure notifications for the repository. An external monitor can run `python3 scripts/check_feed.py https://raw.githubusercontent.com/alexzorin/ssh-hosting-filter/generated/feed.json` and alert on a nonzero exit. Append IP addresses to print hosting and AU membership.

The daily publisher and manual dispatch validate a complete snapshot before pushing to `generated`. `inputs_changed` compares upstream input digests and release metadata with the previous snapshot. `generated_at` advances on successful heartbeat publications. Before overriding a count or coverage rejection, inspect the source changes and review a change to the generator limits in `main`. See [data attribution](DATA-LICENSES.md).

```bash
python3 -m unittest discover -s tests -v
sudo python3 tests/integration.py
```

The integration test requires Linux, nftables, iproute2, and permission to create network namespaces. The release workflow builds the standalone installer from the tag and publishes the installer and its checksum.

## Deployment and legacy migration

Inventory each external server before rollout. Record its Debian version, listening SSH port, ingress interface, current firewall, intended country policy, recent successful SSH source addresses and recovery access. Check those source addresses locally with the current feed. Install on one server first, authenticate in a new SSH session to the intended destination and check an unaffected service. Validate boot restore and scheduled refresh on a disposable system before repeating on the second server.

For the legacy systems, capture the exact exemptions from each live local config. Preserve TCP/22 and AU on both systems, using `vmbr0` on `syd-01` and `eth0` in the app container. Archive the legacy generator, settings, saved rules, live `inet ssh_au` table and systemd enablement. Stop and disable the legacy timer, and wait for any active refresh to finish. With console access available, use the migration procedure in [MIGRATION.md](MIGRATION.md).
