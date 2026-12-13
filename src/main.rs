mod feed;
mod firewall;

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{BufReader, ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    process::ExitCode,
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use tempfile::NamedTempFile;

const STATE: &str = "/var/lib/ssh-hosting-filter";
const CONFIG_DIR: &str = "/etc/ssh-hosting-filter";
const CONFIG: &str = "/etc/ssh-hosting-filter/config.json";
const ACTIVE: &str = "/var/lib/ssh-hosting-filter/active.json";

#[derive(Clone, Copy, Serialize, Deserialize, ValueEnum)]
enum Country {
    #[serde(rename = "AU")]
    #[value(name = "AU")]
    Australia,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    public_interfaces: Vec<String>,
    ssh_port: u16,
    allow_country: Option<Country>,
    hosting_exemptions: Vec<IpNet>,
}

impl Config {
    fn validate(&mut self) -> Result<()> {
        ensure!(
            !self.public_interfaces.is_empty(),
            "choose at least one public interface"
        );
        ensure!(self.ssh_port != 0, "SSH port must be nonzero");
        for name in &self.public_interfaces {
            ensure!(
                (1..=15).contains(&name.len())
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte)),
                "invalid interface name {name:?}"
            );
            nix::net::if_::if_nametoindex(name.as_str())
                .with_context(|| format!("interface {name:?} does not exist"))?;
        }
        for prefix in &self.hosting_exemptions {
            ensure!(
                prefix.addr() == prefix.network(),
                "exemption {prefix} has host bits set"
            );
        }
        self.public_interfaces.sort();
        self.public_interfaces.dedup();
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    generated_at: DateTime<Utc>,
    rules: String,
}

#[derive(Deserialize)]
struct SnapshotMetadata {
    generated_at: DateTime<Utc>,
    #[serde(rename = "rules")]
    _rules: IgnoredAny,
}

#[derive(Parser)]
#[command(version, about = "Filter new SSH connections by source network")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check or activate a local policy
    Configure(Configure),
    /// Fetch the published snapshot and refresh local rules
    Refresh,
    /// Restore the saved rules without network access
    Restore,
    /// Report the saved feed timestamp and live table state
    Status,
    /// Remove the managed table
    RemoveTable,
    #[command(hide = true)]
    AdoptV1,
}

#[derive(Args)]
struct Configure {
    #[arg(long)]
    public_interface: Vec<String>,
    #[arg(long)]
    ssh_port: Option<u16>,
    #[arg(long)]
    allow_country: Option<Country>,
    #[arg(long)]
    exempt_hosting: Vec<IpNet>,
    #[arg(long)]
    check: bool,
}

fn run(command: Command) -> Result<()> {
    ensure!(
        nix::unistd::geteuid().is_root(),
        "root privileges are required"
    );
    if matches!(command, Command::AdoptV1) {
        // The Debian migration hook holds the shared v1 lock for the entire handoff.
        return adopt_v1();
    }

    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(STATE)?;
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(Path::new(STATE).join("lock"))
        .context("open the policy lock")?;
    lock.lock().context("lock the policy")?;

    match command {
        Command::Configure(args) => configure(args),
        Command::Refresh => {
            let file = File::open(CONFIG)
                .with_context(|| format!("open {CONFIG}; configure the filter first"))?;
            let config =
                serde_json::from_reader(BufReader::new(file)).context("parse local policy")?;
            activate(config, false, false)
        }
        Command::Restore => {
            if let Some(file) = open_snapshot()? {
                let snapshot: Snapshot =
                    serde_json::from_reader(file).context("parse saved policy")?;
                firewall::transaction(Some(&snapshot.rules), false)
                    .context("restore saved policy")?;
            }
            Ok(())
        }
        Command::Status => {
            let saved_feed_timestamp = match open_snapshot()? {
                Some(file) => {
                    let metadata: SnapshotMetadata =
                        serde_json::from_reader(file).context("parse saved policy")?;
                    Some(metadata.generated_at)
                }
                None => None,
            };
            println!(
                "{}",
                serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "live_table": firewall::present()?,
                    "saved_feed_timestamp": saved_feed_timestamp,
                })
            );
            Ok(())
        }
        Command::RemoveTable => firewall::transaction(None, false),
        Command::AdoptV1 => unreachable!(),
    }
}

fn configure(args: Configure) -> Result<()> {
    let mut config: Config = match File::open(CONFIG) {
        Ok(file) => serde_json::from_reader(BufReader::new(file)).context("parse local policy")?,
        Err(error) if error.kind() == ErrorKind::NotFound => Config {
            public_interfaces: Vec::new(),
            ssh_port: 22,
            allow_country: None,
            hosting_exemptions: Vec::new(),
        },
        Err(error) => return Err(error).with_context(|| format!("open {CONFIG}")),
    };
    if !args.public_interface.is_empty() {
        config.public_interfaces = args.public_interface;
    }
    if let Some(port) = args.ssh_port {
        config.ssh_port = port;
    }
    if let Some(country) = args.allow_country {
        config.allow_country = Some(country);
    }
    if !args.exempt_hosting.is_empty() {
        config.hosting_exemptions = args.exempt_hosting;
    }
    activate(config, args.check, true)
}

fn activate(mut config: Config, check: bool, save_config: bool) -> Result<()> {
    config.validate()?;
    let feed = feed::fetch()?;
    let snapshot = Snapshot {
        rules: firewall::render(&config, &feed)?,
        generated_at: feed.generated_at,
    };
    if check {
        firewall::transaction(Some(&snapshot.rules), true).context("check candidate policy")?;
        println!("Preflight passed");
        return Ok(());
    }

    let staged_config = if save_config {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(CONFIG_DIR)?;
        Some(stage(CONFIG_DIR, &config)?)
    } else {
        None
    };
    let staged_rules = stage(STATE, &snapshot)?;
    firewall::transaction(Some(&snapshot.rules), false).context("apply candidate policy")?;
    promote(staged_rules, ACTIVE)
        .context("live rules changed but saving the effective policy failed")?;
    if let Some(file) = staged_config {
        promote(file, CONFIG)
            .context("live rules changed but saving the requested settings failed")?;
    }
    println!("Applied feed published {}", snapshot.generated_at);
    Ok(())
}

fn open_snapshot() -> Result<Option<BufReader<File>>> {
    match File::open(ACTIVE) {
        Ok(file) => Ok(Some(BufReader::new(file))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("open {ACTIVE}")),
    }
}

fn stage(dir: &str, value: &impl Serialize) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(dir).with_context(|| format!("stage file in {dir}"))?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn promote(file: NamedTempFile, path: &str) -> Result<()> {
    file.persist(path)
        .with_context(|| format!("replace {path}"))?;
    let parent = Path::new(path)
        .parent()
        .context("missing parent directory")?;
    File::open(parent)?
        .sync_all()
        .with_context(|| format!("sync directory for {path}"))
}

fn adopt_v1() -> Result<()> {
    #[derive(Deserialize)]
    struct V1State {
        current: Snapshot,
    }
    let source = Path::new(STATE).join("snapshots.json");
    let file = File::open(&source).context("open the v1 boot snapshot")?;
    let v1: V1State =
        serde_json::from_reader(BufReader::new(file)).context("read the v1 boot snapshot")?;
    let _: Config =
        serde_json::from_slice(&fs::read(CONFIG)?).context("read the v1 configuration")?;
    firewall::transaction(Some(&v1.current.rules), true)
        .context("validate the v1 boot snapshot")?;
    promote(stage(STATE, &v1.current)?, ACTIVE)
}

fn main() -> ExitCode {
    if let Err(error) = run(Cli::parse().command) {
        eprintln!("ssh-hosting-filter: {error:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
