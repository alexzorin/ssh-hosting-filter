# Upgrade an existing installation

Install the `.deb` as described in the [README](README.md#install-or-upgrade). For a v1 installer-managed host, the package validates the saved boot policy locally before retiring the old updater. It keeps the live table and local settings, transfers the standard unit enablement, and archives the old updater, units, and snapshots in `/var/lib/ssh-hosting-filter/v1/`. A rejected import keeps the old launcher available. Re-run package configuration after correcting the reported problem.

Verify the unit paths and restart behavior on one host before rolling out more widely. If you have a custom unit override that names a v1 script path directly, update it to invoke the packaged command.

## Standalone Australia-only filter

For installations managed by a different installer or with an `inet ssh_au` table, arrange console or private access and inventory the old timer, boot loader, rules, and configuration. Back up the live table and settings. Stop the old timer and wait for any refresh to finish. Disable its boot loader once you are ready to hand over policy.

Use the new package’s `configure --check` with the interface, port, country, and exemptions for that host. Activate the packaged filter while the old table still provides coverage. Confirm the new table and boot snapshot are present, then remove the old table in a deliberate cutover and verify a fresh SSH login. Keep the backed-up table available for restoring from the console.
