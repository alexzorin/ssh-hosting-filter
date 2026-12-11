#!/usr/bin/python3
"""Manage the local SSH hosting filter under an exclusive host lock."""
import argparse
import datetime as dt
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile

from feed import FAMILIES, MAX_FEED, download, normalize, validate

VERSION = "@VERSION@"
FEED_URL = "https://raw.githubusercontent.com/@REPOSITORY@/generated/feed.json"
STATE = Path("/var/lib/ssh-hosting-filter")
CONFIG = Path("/etc/ssh-hosting-filter/config.json")
LIB = Path("/usr/local/lib/ssh-hosting-filter")
COMMAND = Path("/usr/local/sbin/ssh-hosting-filter")
UNIT_DIR = Path("/etc/systemd/system")
TABLE = "inet ssh_hosting_filter"
MARKER = "managed by ssh-hosting-filter"
BOOT = "ssh-hosting-filter-boot.service"
TIMER = "ssh-hosting-filter-refresh.timer"
REFRESH = "ssh-hosting-filter-refresh.service"
UNITS = (BOOT, REFRESH, TIMER)
DEFAULT = dict(public_interfaces=[], ssh_port=22, allow_country=None, hosting_exemptions=[])


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, timeout=120, **kwargs)


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temp = Path(file.name)
        try:
            os.fchmod(file.fileno(), mode)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temp, path)
            sync_dir(path.parent)
        finally:
            temp.unlink(missing_ok=True)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, obj):
    atomic(path, (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode())


def read(path, default=None):
    return json.loads(path.read_bytes()) if path.exists() else default


def config(value, check_interfaces=True):
    if value.keys() != DEFAULT.keys():
        raise ValueError("invalid configuration keys")
    interfaces = value["public_interfaces"]
    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError("supply at least one --public-interface")
    actual = {name for _, name in socket.if_nameindex()} if check_interfaces else set()
    for name in interfaces:
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", name)
                or check_interfaces and name not in actual):
            raise ValueError(f"invalid or missing interface: {name!r}")
    port = value["ssh_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("SSH port must be 1–65535")
    if value["allow_country"] not in (None, "AU"):
        raise ValueError("allow_country must be null or AU")
    exemptions = value["hosting_exemptions"]
    if not isinstance(exemptions, list) or any(
            not isinstance(item, str) or "/" not in item or "%" in item for item in exemptions):
        raise ValueError("hosting exemptions must be CIDRs")
    return dict(value, public_interfaces=sorted(set(interfaces)),
                hosting_exemptions=sorted({str(ip.ip_network(item)) for item in exemptions}))


def render(scope, feed):
    lines = [f"table {TABLE} {{", f' comment "{MARKER}"']
    rules = []
    for family, key in FAMILIES:
        selector = "ip" if family == 4 else "ip6"

        def add_set(name, rows):
            elements = ",\n   ".join(lo if lo == hi else f"{lo}-{hi}" for lo, hi in rows)
            lines.extend((f" set {name} {{", f"  type {key}_addr", "  flags interval",
                          f"  elements = {{ {elements} }}", " }"))

        if scope["allow_country"]:
            add_set(f"au{family}", feed["countries"]["AU"][key])
            rules.append(f"{selector} saddr != @au{family} counter name country{family} drop")
            lines.append(f" counter country{family} {{ }}")
        add_set(f"hosting{family}", feed["hosting"][key])
        exemptions = []
        for value in scope["hosting_exemptions"]:
            network = ip.ip_network(value)
            if network.version == family:
                exemptions.append([str(network.network_address), str(network.broadcast_address)])
        match = ""
        if exemptions:
            add_set(f"exempt{family}", normalize(exemptions, family, public=False))
            match = f"{selector} saddr != @exempt{family} "
        lines.append(f" counter hosting_drop{family} {{ }}")
        rules.append(f"{selector} saddr @hosting{family} {match}counter name hosting_drop{family} drop")
    interfaces = ", ".join(json.dumps(name) for name in scope["public_interfaces"])
    lines.extend((" chain input {", "  type filter hook input priority -10; policy accept;",
                  f"  iifname {{ {interfaces} }} tcp dport {scope['ssh_port']} ct state new jump ssh",
                  " }", " chain ssh {", *("  " + rule for rule in rules), " }", "}"))
    return "\n".join(lines) + "\n"


def live():
    tables = json.loads(run("nft", "-j", "list", "tables", capture_output=True).stdout)
    if not any(row.get("table", {}).get("family") == "inet"
               and row["table"].get("name") == "ssh_hosting_filter" for row in tables["nftables"]):
        return None
    result = run("nft", "-nn", "list", "table", *TABLE.split(), capture_output=True).stdout
    if f'comment "{MARKER}"' not in result:
        raise ValueError(f"foreign table {TABLE} already exists")
    return result


def transaction(before, rules, check_only=False, extra=""):
    commands = extra + (f"delete table {TABLE}\n" if before else "")
    if rules:
        commands += f'create table {TABLE} {{ comment "{MARKER}"; }}\n' + rules
    if commands:
        run("nft", "--check", "--file", "-", input=commands)
        if not check_only:
            run("nft", "--file", "-", input=commands)


def candidate(scope):
    data = download(FEED_URL, MAX_FEED)
    feed = validate(data, dt.datetime.now(dt.timezone.utc))
    return dict(scope=scope, rules=render(scope, feed), generated_at=feed["generated_at"],
                sha256=hashlib.sha256(data).hexdigest())


def restore_file(path, previous):
    if previous is None:
        path.unlink(missing_ok=True)
        sync_dir(path.parent)
    else:
        atomic(path, previous[0], previous[1])


def backup(path):
    return (path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None


def activate(old, before, new, previous=None, legacy=None):
    path = STATE / "snapshots.json"
    saved = backup(path)
    current = old.get("current")
    changed = not before or not current or current["rules"] != new["rules"]
    if changed:
        if legacy:
            transaction(before, new["rules"], extra="delete table inet ssh_au\n")
        else:
            transaction(before, new["rules"])
    try:
        save(path, dict(current=new, previous=previous if changed else old.get("previous")))
    except Exception:
        try:
            if changed:
                if legacy:
                    transaction(live(), before, extra=legacy + "\n")
                else:
                    transaction(live(), before)
        finally:
            restore_file(path, saved)
        raise


def install(args, state, before):
    for command in ("systemctl", "nft", "curl"):
        if not shutil.which(command):
            raise ValueError(f"missing {command}; see package prerequisites")
    if not Path("/run/systemd/system").is_dir() or not Path("/etc/ssl/certs/ca-certificates.crt").is_file():
        raise ValueError("systemd and CA certificates are required")
    scope = read(CONFIG, DEFAULT)
    overrides = dict(public_interfaces=args.public_interface, ssh_port=args.ssh_port,
                     allow_country=args.allow_country, hosting_exemptions=args.exempt_hosting)
    scope = config(dict(scope, **{key: val for key, val in overrides.items() if val is not None}))
    legacy = None
    if args.replace_legacy_ssh_au:
        if before or state.get("current"):
            raise ValueError("legacy replacement requires a first install")
        legacy = run("nft", "-nn", "list", "table", "inet", "ssh_au", capture_output=True).stdout
    new = candidate(scope)
    transaction(before, new["rules"], check_only=True,
                extra="delete table inet ssh_au\n" if legacy else "")
    if args.check:
        print("Preflight passed")
        return
    bundle = Path(__file__).resolve().parent
    LIB.mkdir(mode=0o755, exist_ok=True)
    CONFIG.parent.mkdir(mode=0o700, exist_ok=True)
    files = {LIB / name: ((bundle / name).read_bytes(), 0o644) for name in ("apply.py", "feed.py")}
    files.update({UNIT_DIR / name: ((bundle / name).read_bytes(), 0o644) for name in UNITS})
    files[COMMAND] = (b'#!/bin/sh\nexec /usr/bin/python3 /usr/local/lib/ssh-hosting-filter/apply.py "$@"\n', 0o755)
    originals = {path: backup(path) for path in (*files, CONFIG, STATE / "snapshots.json")}
    enabled = {unit: subprocess.run(["systemctl", "is-enabled", "--quiet", unit]).returncode == 0
               for unit in (BOOT, TIMER)}
    active = subprocess.run(["systemctl", "is-active", "--quiet", TIMER]).returncode == 0
    activated = False
    try:
        for path, (data, mode) in files.items():
            atomic(path, data, mode)
        save(CONFIG, scope)
        run("systemctl", "daemon-reload")
        activate(state, before, new, state.get("current"), legacy)
        activated = True
        run("systemctl", "enable", BOOT)
        run("systemctl", "enable", "--now", TIMER)
    except Exception:
        errors = []

        def recover(operation, *values):
            try:
                operation(*values)
            except Exception as error:
                errors.append(str(error))

        if not active:
            recover(run, "systemctl", "stop", TIMER)
        for unit, was_enabled in enabled.items():
            if not was_enabled:
                recover(run, "systemctl", "disable", unit)
        if activated and (not before or state.get("current", {}).get("rules") != new["rules"]):
            if legacy:
                recover(lambda: transaction(live(), before, extra=legacy + "\n"))
            else:
                recover(lambda: transaction(live(), before))
        for path, original in originals.items():
            recover(restore_file, path, original)
        recover(run, "systemctl", "daemon-reload")
        if errors:
            print("Install recovery errors:", *errors, flush=True)
        raise


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    installer = commands.add_parser("install")
    installer.add_argument("--public-interface", action="append")
    installer.add_argument("--ssh-port", type=int)
    installer.add_argument("--allow-country", choices=("AU",))
    installer.add_argument("--exempt-hosting", action="append")
    installer.add_argument("--check", action="store_true")
    installer.add_argument("--replace-legacy-ssh-au", action="store_true")
    for command in ("refresh", "boot", "status", "rollback", "remove-table"):
        commands.add_parser(command)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Root privileges are required\n")
    os.umask(0o077)
    if args.command == "install" and not shutil.which("nft"):
        parser.exit(1, "Install the nftables package first.\n")
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            state = read(STATE / "snapshots.json", {})
            before = live()
            if before and not state.get("current"):
                raise ValueError(f"existing table {TABLE} has no local ownership state")
            if args.command == "install":
                install(args, state, before)
            elif args.command == "status":
                current = state.get("current", {})
                print(json.dumps(dict(version=VERSION, config=read(CONFIG),
                                      effective_scope=current.get("scope"),
                                      generated_at=current.get("generated_at"), sha256=current.get("sha256"),
                                      last_refresh=read(STATE / "refresh.json")), indent=2))
                if before:
                    run("nft", "list", "counters", "table", *TABLE.split())
            elif args.command == "remove-table":
                transaction(before, None)
            elif args.command == "boot":
                transaction(before, state["current"]["rules"])
            elif args.command == "rollback":
                old = state.get("previous")
                if not old:
                    raise ValueError("no previous snapshot")
                transaction(before, old["rules"], check_only=True)
                # The durable snapshot carries its own effective scope. Local config
                # remains the desired policy for the next deliberate refresh.
                activate(state, before, old, state["current"])
            else:
                try:
                    new = candidate(config(read(CONFIG)))
                    activate(state, before, new, state.get("current"))
                except Exception as error:
                    record_refresh(str(error))
                    raise
                record_refresh("success")
        except (OSError, KeyError, TypeError, ValueError, AttributeError, subprocess.SubprocessError) as error:
            parser.exit(1, f"ssh-hosting-filter: {error}\n")


def record_refresh(outcome):
    save(STATE / "refresh.json",
         dict(at=dt.datetime.now(dt.timezone.utc).isoformat(), outcome=outcome))
    print(f"Refresh: {outcome}", flush=True)


if __name__ == "__main__":
    main()
