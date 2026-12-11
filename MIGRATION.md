# Replace the legacy Australia SSH filter

Perform this on one host at a time with console or private access. Record the legacy unit names and their enablement and active states. Back up the settings, generator, saved rules and running table to a root-only directory.

```bash
sudo sh -c 'umask 077; nft -nn list table inet ssh_au > /root/ssh_au.before.nft'
```

Compare the exact legacy port, interface, country and exemption policy against the new settings. Review source coverage differences between the saved legacy allowlist and the current feed, including the normal administrator source paths. Stop and disable the old timer and ensure its service has finished. Disable the legacy boot loader after backing it up, without stopping it if its stop action removes live rules.

Download and verify the tagged installer as described in the README. For the Proxmox host, use `vmbr0`. For the app container use `eth0`. Include each exemption from that host as its own `--exempt-hosting` flag. First run the installer with the same arguments and `--check`, then repeat without `--check` to activate.

```bash
sudo bash install.sh --public-interface eth0 --ssh-port 22 --allow-country AU --replace-legacy-ssh-au
```

The migration option requires a first install. It checks and applies one nftables transaction that removes `inet ssh_au` and installs `inet ssh_hosting_filter`. Confirm a fresh authenticated public or private SSH login matching the intended admin path, verify app or host health, and start the new refresh service manually. Keep the legacy timer disabled.

To reverse the cutover, stop and disable the new timer and boot unit, then stop the new refresh service. While connected through the console or a private path, restore the legacy table and remove the new table in one transaction.

```bash
sudo sh -ec '
  umask 077
  { printf "delete table inet ssh_hosting_filter\n"; cat /root/ssh_au.before.nft; } > /root/ssh-au-reverse.nft
  nft --check --file /root/ssh-au-reverse.nft
  nft --file /root/ssh-au-reverse.nft
'
```

Restore the old generator and saved state as needed. Restore legacy boot and timer enablement and active states from the inventory. Verify a fresh authenticated login. Archive the replacement's local state and uninstall its files if a future first-install migration will be required.
