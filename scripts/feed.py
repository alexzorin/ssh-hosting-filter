"""Schema 1 validation and bounded HTTPS downloads."""
import datetime as dt
import ipaddress as ip
import json
import re
import subprocess
import tempfile

MAX_FEED = 16 * 1024 * 1024
FAMILIES = ((4, "ipv4"), (6, "ipv6"))
# Explicit exclusions supplement the platform's ipaddress registry.
EXCLUDED = {
    4: tuple(map(ip.ip_network, ("192.0.0.0/24", "192.88.99.0/24", "224.0.0.0/4"))),
    6: tuple(map(ip.ip_network, ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))),
}
GLOBAL_V6 = ip.ip_network("2000::/3")


def download(url, limit):
    with tempfile.TemporaryFile() as file:
        with subprocess.Popen(
            ["curl", "--disable", "-sSL", "--proto", "=https", "--proto-redir",
             "=https", "--max-time", "90", "--max-redirs", "3", "--max-filesize",
             str(limit), "-o", "-", "-w", "%{stderr}%{http_code}", url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as result:
            # Cap chunked transfers even on Debian 12 curl, which needs a
            # Content-Length header to enforce --max-filesize itself.
            remaining = limit + 1
            while remaining:
                chunk = result.stdout.read(min(remaining, 65536))
                if not chunk:
                    break
                file.write(chunk)
                remaining -= len(chunk)
            if remaining == 0:
                result.kill()
                raise ValueError(f"download exceeds size limit for {url}")
            stderr = result.communicate(timeout=5)[1]
        status = stderr[-3:]
        if result.returncode:
            raise ValueError(f"download failed for {url}: {stderr.decode(errors='replace')}")
        if status == b"404":
            raise FileNotFoundError(url)
        if status != b"200":
            raise ValueError(f"unexpected HTTP status for {url}: {status!r}")
        file.seek(0)
        data = file.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError(f"invalid download size for {url}")
        return data


def endpoints(pair, family, public=True, country=False):
    if not isinstance(pair, (list, tuple)) or len(pair) != 2:
        raise ValueError("expected two endpoints")
    if any(not isinstance(value, str) or "%" in value for value in pair):
        raise ValueError("expected unscoped textual addresses")
    lo, hi = map(ip.ip_address, pair)
    if lo.version != family or hi.version != family or lo > hi:
        raise ValueError(f"invalid IPv{family} range: {pair}")
    if public:
        # At most the span of a /8 (IPv4) or /16 (IPv6 hosting), including after merging.
        # Country aggregates may reach /12, as in DB-IP’s 2410:8000:: range.
        if int(hi) - int(lo) + 1 > 2 ** (24 if family == 4 else 116 if country else 112):
            raise ValueError(f"range too broad: {pair}")
        if family == 6 and (lo not in GLOBAL_V6 or hi not in GLOBAL_V6):
            raise ValueError(f"non-public range: {pair}")
        for network in ip.summarize_address_range(lo, hi):
            if (not network.is_global or not network.network_address.is_global
                    or not network.broadcast_address.is_global
                    or any(network.overlaps(block) for block in EXCLUDED[family])):
                raise ValueError(f"non-public range: {pair}")
    return int(lo), int(hi)


def normalize(ranges, family, public=True, country=False):
    merged = []
    for lo, hi in sorted(endpoints(pair, family, public, country) for pair in ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(hi, merged[-1][1])
        else:
            merged.append([lo, hi])
    address = ip.IPv4Address if family == 4 else ip.IPv6Address
    result = [[str(address(lo)), str(address(hi))] for lo, hi in merged]
    if public:
        for pair in result:
            endpoints(pair, family, country=country)
    return result


def datasets(feed):
    yield feed["hosting"]
    yield feed["countries"]["AU"]


def validate(data, now=None):
    feed = json.loads(data)
    if type(feed["schema_version"]) is not int or feed["schema_version"] != 1:
        raise ValueError("unknown schema version")
    stamp = feed["generated_at"]
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", stamp):
        raise ValueError("expected RFC 3339 UTC timestamp")
    # Python < 3.11 requires a numeric UTC offset.
    generated = dt.datetime.fromisoformat(stamp[:-1] + "+00:00")
    if now is not None and not now - dt.timedelta(days=7) <= generated <= now + dt.timedelta(minutes=5):
        raise ValueError("feed stale or clock skew exceeds five minutes")
    if not isinstance(feed["sources"], dict) or not feed["sources"]:
        raise ValueError("missing source metadata")
    for index, dataset in enumerate(datasets(feed)):
        for family, key in FAMILIES:
            ranges = dataset[key]
            if not isinstance(ranges, list) or not ranges or ranges != normalize(ranges, family, country=index == 1):
                raise ValueError(f"empty or non-normalized {key} dataset")
    return feed
