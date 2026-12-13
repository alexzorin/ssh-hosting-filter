use std::{
    ffi::CString,
    fmt::{Display, Write},
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use libnftables_rs::{CtxFlags, NftCtx, OutputFlags};
use serde_json::Value;

use crate::{Config, feed::Feed};

const NAME: &str = "ssh_hosting_filter";
const TABLE: &str = "inet ssh_hosting_filter";
const OWNER: &str = "managed by ssh-hosting-filter";

fn interval_set(
    rules: &mut String,
    name: &str,
    kind: &str,
    elements: impl IntoIterator<Item = impl Display>,
) -> std::fmt::Result {
    write!(
        rules,
        " set {name} {{ type {kind}; flags interval; auto-merge; elements = {{ "
    )?;
    for (index, element) in elements.into_iter().enumerate() {
        if index != 0 {
            rules.push_str(", ");
        }
        write!(rules, "{element}")?;
    }
    rules.push_str(" }; }\n");
    Ok(())
}

fn elements<T: Display + Eq>(ranges: &[[T; 2]]) -> impl Iterator<Item = String> {
    ranges.iter().map(|[lo, hi]| {
        if lo == hi {
            lo.to_string()
        } else {
            format!("{lo}-{hi}")
        }
    })
}

pub fn render(config: &Config, feed: &Feed) -> Result<String> {
    let mut rules = format!("table {TABLE} {{\n comment \"{OWNER}\"\n");
    interval_set(
        &mut rules,
        "hosting4",
        "ipv4_addr",
        elements(&feed.hosting.ipv4),
    )?;
    interval_set(
        &mut rules,
        "hosting6",
        "ipv6_addr",
        elements(&feed.hosting.ipv6),
    )?;
    if config.allow_country.is_some() {
        interval_set(
            &mut rules,
            "au4",
            "ipv4_addr",
            elements(&feed.australia().ipv4),
        )?;
        interval_set(
            &mut rules,
            "au6",
            "ipv6_addr",
            elements(&feed.australia().ipv6),
        )?;
    }

    let (exempt4, exempt6) = config
        .hosting_exemptions
        .iter()
        .partition::<Vec<&IpNet>, _>(|net| matches!(net, IpNet::V4(_)));
    let mut hosting = String::new();
    for (suffix, ip, kind, exempt) in [
        ("4", "ip", "ipv4_addr", exempt4),
        ("6", "ip6", "ipv6_addr", exempt6),
    ] {
        write!(hosting, "  {ip} saddr @hosting{suffix}")?;
        if !exempt.is_empty() {
            interval_set(&mut rules, &format!("exempt{suffix}"), kind, exempt)?;
            write!(hosting, " {ip} saddr != @exempt{suffix}")?;
        }
        hosting.push_str(" counter drop\n");
    }

    let names = config
        .public_interfaces
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        rules,
        " chain input {{\n  type filter hook input priority -10; policy accept;\n  iifname {{ {names} }} tcp dport {} tcp flags & (syn | ack) == syn jump ssh\n }}\n chain ssh {{",
        config.ssh_port
    )?;
    if config.allow_country.is_some() {
        rules.push_str("  ip saddr != @au4 counter drop\n  ip6 saddr != @au6 counter drop\n");
    }
    write!(rules, "{hosting} }}\n}}\n")?;
    Ok(rules)
}

pub fn transaction(rules: Option<&str>, dry_run: bool) -> Result<()> {
    let live = present()?;
    let mut commands = String::new();
    if live {
        writeln!(commands, "delete table {TABLE}")?;
    }
    if let Some(rules) = rules {
        // Exclusive creation keeps a concurrently created table from being merged.
        writeln!(commands, "create table {TABLE} {{ comment \"{OWNER}\"; }}")?;
        commands.push_str(rules);
    }
    if !commands.is_empty() {
        run(&commands, OutputFlags::empty(), dry_run)?;
    }
    Ok(())
}

pub fn present() -> Result<bool> {
    let listing: Value = serde_json::from_str(&run("list tables", OutputFlags::JSON, false)?)?;
    let tables = listing["nftables"]
        .as_array()
        .context("nftables returned no table list")?;
    if !tables
        .iter()
        .any(|entry| entry["table"]["family"] == "inet" && entry["table"]["name"] == NAME)
    {
        return Ok(false);
    }
    let table = run(&format!("list table {TABLE}"), OutputFlags::TERSE, false)?;
    let marker = format!("\tcomment \"{OWNER}\"");
    ensure!(
        table.lines().any(|line| line == marker),
        "refusing to modify foreign table {TABLE}"
    );
    Ok(true)
}

fn run(commands: &str, flags: OutputFlags, dry_run: bool) -> Result<String> {
    let mut nft = NftCtx::new(CtxFlags::DEFAULT).context("open nftables context")?;
    nft.buffer_output()?;
    nft.buffer_error()?;
    nft.set_output_flags(flags);
    nft.set_dry_run(dry_run);
    if let Err(error) = nft.run_cmd_from_buffer(&CString::new(commands)?) {
        let details = nft
            .get_error()
            .map(|message| message.to_string_lossy())
            .unwrap_or_default();
        bail!("{error}: {}", details.trim());
    }
    Ok(nft
        .get_output()
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default())
}
