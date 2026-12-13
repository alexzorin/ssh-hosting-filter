# SSH source filtering design

## Outcome

On Debian, block new inbound SSH connections on explicitly selected interfaces when their source belongs to a hosting or VPN network. An optional Australia-only policy also blocks sources outside Australia. A hosting exemption bypasses the hosting check only. Both address families follow the same policy. Established sessions, other ports, other interfaces, and unrelated firewall rules stay outside this filter’s scope.

Installing a package on a fresh machine leaves the filter inactive until an administrator chooses the ingress interfaces. Installing it over a recognized earlier installation transfers management to the package while keeping the effective rules in place.

## Core operations

| Operation | Smallest implementation |
| --- | --- |
| Read the administrator’s policy | Use one root-owned JSON file with interfaces, SSH port, an optional country restriction, and exemption CIDRs. Deserialize it into a concrete type with Serde. Check the interface names, require at least one interface, and use `ipnet` for the prefixes. |
| Obtain the network data | Make one bounded HTTPS request for a versioned snapshot containing its publication time and the lists needed to classify sources. Use blocking `ureq` with Rustls and the system trust store. Set an overall deadline and limit the bytes read from the response, including responses without a declared length. [ureq configuration](https://docs.rs/ureq/latest/ureq/config/struct.ConfigBuilder.html) |
| Validate the candidate | Require a supported format, plausible timestamp, and nonempty data for each required list and address family. Parse the published IPv4 and IPv6 range endpoints using the standard address types. Bound the number of ranges and reject reversed endpoints or a range starting at the unspecified address. A failed download or invalid candidate leaves the last accepted policy in effect. |
| Describe the firewall rules | Use one dedicated `inet` table and one small, deterministic renderer. Put IPv4 and IPv6 ranges into separate interval sets. Let nftables merge overlapping entries with `auto-merge`. Match initial TCP SYNs on the configured port and interfaces. This keeps sessions open even when connection tracking starts after those sessions were established. Match only the two reasons to drop. [Debian nftables manual](https://manpages.debian.org/bookworm/nftables/nft.8.en.html) |
| Apply the policy | Check that the dedicated table is absent or owned by this program. Replace it in a single nftables transaction. Call the published `libnftables-rs` binding directly for inspection, dry-run, and application. Verify those three calls against Debian 12 and 13 before choosing the binding for release. [`NftCtx` API](https://docs.rs/libnftables-rs/latest/libnftables_rs/struct.NftCtx.html) |
| Save and restore an effective policy | Keep one root-owned file containing the last activated rules and the feed timestamp. Write and sync the candidate in a same-directory `tempfile`. Apply the rules, then atomically replace the saved file and sync its directory. At boot, apply the saved rules without making a network request or applying the download freshness check. |
| Run periodically | Run the same refresh command from a persistent systemd timer. Use a one-shot unit for boot restore. Record success, rejection, and kernel errors in the systemd journal. Serialize manual runs, refresh, boot restore, and migration with one file lock. |

The drop decision for a connection in scope is:

```text
(country restriction is enabled AND source is outside the country)
OR
(source is in a hosting range AND source has no hosting exemption)
```

The filter hands all other traffic back to the host’s existing firewall policy.

## How the operations combine

- **Configure or refresh:** Read policy → fetch and validate data → render the candidate → stage the saved file → apply one kernel transaction → promote the staged file. First activation and scheduled refresh use this same path. Preflight ends after rendering and an nftables dry-run, without staging a file or changing the live table.
- **Restore at boot:** Read the saved policy → replace the managed table. With no saved policy, there is nothing to restore.
- **Inspect:** Read the saved feed timestamp and the live table. Report an absent table and a missing saved policy explicitly. Refresh failures are available in the journal.

The kernel transaction and file rename are separate commit points. If a process exits between them, the live policy can be newer than the saved one. Reboot restores the last saved policy, and the next successful refresh brings both up to date. Report a promotion failure after applying as a partial update. A failure before the rename leaves the previous file in place. This contract needs one saved file and one staging file.

## Distribution and handoff

- **Package:** Have Debian own the binary and the systemd units. Use debhelper’s existing unit lifecycle support. Build the same source natively for `amd64` and `arm64` against the oldest supported Debian userspace. A version tag runs the unit tests, builds both packages, and publishes them with checksums. [`dh_installsystemd`](https://manpages.debian.org/bookworm/debhelper/dh_installsystemd.1.en.html)
- **Upgrade:** Recognize an earlier installation by known ownership evidence. Under the lock, quiesce its scheduled writer and verify that its effective policy can be restored offline. Preserve administrator settings, the effective policy, timer enablement, and unit overrides. Hand the existing filter over to the packaged binary and units, then archive the superseded installer files. A retry must be able to finish an interrupted handoff. If ownership or offline restore cannot be established, stop before retiring the earlier installation.
- **Data:** Treat the published snapshot as an input contract. Keep the existing scheduled and manually triggered GitHub Actions publisher and its independent freshness check. Hosts fetch only the final snapshot.

The runtime is one short-lived program, one policy file, one saved policy, and systemd’s existing scheduler and journal. Keep CLI parsing, validation, rendering, and I/O as ordinary functions. Start with the two system tests that cover the most consequential behavior. Exercise the actual IPv4 and IPv6 decision in a network namespace, then install the package over a recognized installation with outbound network disabled and confirm that the same rules survive the upgrade and offline boot.
