"""Build and compare a complete feed before replacing the publication."""
import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import tempfile

from feed import FAMILIES, MAX_FEED, datasets, download, endpoints, normalize, validate

X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter"
DBIP = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
CSV_LIMIT = 128 * 1024 * 1024


def hosting(data, family):
    rows = []
    for line in data.decode("ascii").splitlines():
        value = line.partition("#")[0].strip()
        if value:
            network = ip.ip_network(value)
            rows.append([str(network.network_address), str(network.broadcast_address)])
    return normalize(rows, family)


def australia(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
        raw = compressed.read(CSV_LIMIT + 1)
    if len(raw) > CSV_LIMIT:
        raise ValueError("decompressed CSV exceeds limit")
    rows = {4: [], 6: []}
    for lo, hi, country in csv.reader(io.StringIO(raw.decode("ascii")), strict=True):
        family = ip.ip_address(lo).version
        if not re.fullmatch(r"[A-Z]{2}", country):
            raise ValueError("malformed country code")
        endpoints((lo, hi), family, public=country == "AU", country=True)
        if country == "AU":
            rows[family].append([lo, hi])
    return {key: normalize(rows[family], family, country=True) for family, key in FAMILIES}


def country_release(now):
    month = now.strftime("%Y-%m")
    try:
        return month, download(DBIP.format(month), MAX_FEED)
    except FileNotFoundError:
        month = (now.replace(day=1) - dt.timedelta(days=1)).strftime("%Y-%m")
        return month, download(DBIP.format(month), MAX_FEED)


def source(url, data, attribution, **extra):
    return dict(url=url, sha256=hashlib.sha256(data).hexdigest(),
                attribution=attribution, **extra)


def build(now, prior):
    sources, networks = {}, {}
    for family, key in FAMILIES:
        url = f"{X4B}/{key}.txt"
        raw = download(url, MAX_FEED)
        networks[key] = hosting(raw, family)
        sources[f"x4b_{key}"] = source(url, raw, "X4B (Mathew Heard), MIT; IPLocate.io, CC BY-SA 4.0")
    month, raw = country_release(now)
    sources["dbip"] = source(DBIP.format(month), raw, "IP Geolocation by DB-IP.com, CC BY 4.0", release=month)
    return dict(schema_version=1, generated_at=now.isoformat().replace("+00:00", "Z"),
                sources=sources, inputs_changed=prior is None or prior["sources"] != sources,
                hosting=networks, countries={"AU": australia(raw)})


def compare(old, new):
    # Counts and inclusive address coverage may each shrink by at most 50%
    # or grow by at most 100% per publication. Changes require code review.
    for before, after in zip(datasets(old), datasets(new)):
        for family, key in FAMILIES:
            def coverage(rows):
                return sum(hi - lo + 1 for lo, hi in
                           (endpoints(pair, family, country=True) for pair in rows))
            for name, measure in (("count", len), ("coverage", coverage)):
                previous, current = measure(before[key]), measure(after[key])
                if not previous <= 2 * current <= 4 * previous:
                    raise ValueError(f"abrupt {key} {name}: {previous} -> {current}")


def serialize(feed):
    content = json.dumps(feed, indent=2, sort_keys=True, ensure_ascii=True)
    return (re.sub(r'\[\s+("[:.0-9a-f]+"),\s+("[:.0-9a-f]+")\s+\]',
                   r'[\1, \2]', content) + "\n").encode()


def publish(output, now):
    prior = validate(output.read_bytes()) if output.exists() else None
    candidate = build(now, prior)
    data = serialize(candidate)
    validate(data, now)
    if prior is not None:
        compare(prior, candidate)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temp, output)
        finally:
            temp.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    publish(args.output, dt.datetime.now(dt.timezone.utc))
