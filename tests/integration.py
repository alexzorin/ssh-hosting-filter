"""Exercise installation, IPv4/IPv6 traffic, and v1 migration in disposable Debian."""
from contextlib import ExitStack
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import json
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Event, Thread


CLI = "/usr/sbin/ssh-hosting-filter"
TIMER = "ssh-hosting-filter-refresh.timer"
BOOT = "ssh-hosting-filter-boot.service"
REFRESH = "ssh-hosting-filter-refresh.service"
CONFIG = Path("/etc/ssh-hosting-filter/config.json")
STATE = Path("/var/lib/ssh-hosting-filter")
TABLE = ("inet", "ssh_hosting_filter")
CLIENT = "ssh-filter-client"
V4 = ("1.1.1.1", "1.1.1.2", "1.1.1.3", "8.8.8.8")
V6 = ("2404:6800::1", "2404:6800::2", "2404:6800::3", "2606:4700::1")
TARGETS = ("10.55.0.1", "fd55::1")
CONNECT = """
import socket, sys
target, source, port = sys.argv[1:]
try:
    with socket.create_connection((target, int(port)), 1, (source, 0)) as sock:
        sock.sendall(b'test')
        assert sock.recv(4) == b'test'
except TimeoutError:
    sys.exit(42)
"""


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def table():
    return run("nft", "-nn", "list", "table", *TABLE, capture_output=True).stdout


def setup_feed(work):
    ca = Path("/usr/local/share/ca-certificates/ssh-filter-test.crt")
    key = work / "key.pem"
    cert = work / "server.crt"
    ext = work / "extensions"
    ext.write_text("subjectAltName=DNS:raw.githubusercontent.com\nextendedKeyUsage=serverAuth\n")
    with open("/dev/null", "wb") as quiet:
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=SSH Filter Test CA", "-keyout", work / "ca.key", "-out", ca, stderr=quiet)
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=raw.githubusercontent.com", "-keyout", key,
            "-out", work / "server.csr", stderr=quiet)
        run("openssl", "x509", "-req", "-in", work / "server.csr", "-CA", ca,
            "-CAkey", work / "ca.key", "-extfile", ext, "-days", "1", "-out", cert, stderr=quiet)
    run("update-ca-certificates")
    with open("/etc/hosts", "a", encoding="utf-8") as hosts:
        hosts.write("\n127.0.0.1 raw.githubusercontent.com\n")

    fixture = work / "feed.json"
    fixture.write_text(json.dumps(dict(
        schema_version=1,
        generated_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        sources={"fixture": {}},
        hosting={"ipv4": [[V4[0], V4[1]]], "ipv6": [[V6[0], V6[1]]]},
        countries={"AU": {"ipv4": [[V4[0], V4[2]]], "ipv6": [[V6[0], V6[2]]]}},
    )))

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path.endswith("/generated/feed.json")
            body = fixture.read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    Thread(target=server.serve_forever, daemon=True).start()
    return server, fixture


def traffic(cleanup, package, fixture):
    run("ip", "netns", "add", CLIENT)
    cleanup.callback(run, "ip", "netns", "del", CLIENT)
    run("ip", "link", "add", "public0", "type", "veth", "peer", "name", "peer0", "netns", CLIENT)
    run("ip", "link", "set", "public0", "up")
    run("ip", "-n", CLIENT, "link", "set", "peer0", "up")
    for target, sources, prefix in zip(TARGETS, (V4, V6), (32, 128)):
        options = ("nodad",) if prefix == 128 else ()
        run("ip", "addr", "add", f"{target}/{prefix}", "dev", "public0", *options)
        run("ip", "-n", CLIENT, "route", "add", target, "dev", "peer0")
        for source in sources:
            run("ip", "-n", CLIENT, "addr", "add", f"{source}/{prefix}", "dev", "peer0", *options)
            run("ip", "route", "add", source, "dev", "public0")

    stopping = Event()

    def serve(listener):
        while not stopping.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue

            def echo(client):
                with client:
                    while data := client.recv(1024):
                        client.sendall(data)

            Thread(target=echo, args=(connection,), daemon=True).start()

    listeners = []
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        for port in (22222, 22443):
            listener = cleanup.enter_context(socket.socket(family))
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((address, port))
            listener.listen()
            listener.settimeout(0.2)
            thread = Thread(target=serve, args=(listener,), daemon=True)
            thread.start()
            listeners.append(thread)

    def stop_listeners():
        stopping.set()
        for thread in listeners:
            thread.join()

    cleanup.callback(stop_listeners)

    def connect(target, source, port, expected):
        result = subprocess.run(
            ["ip", "netns", "exec", CLIENT, sys.executable, "-c", CONNECT, target, source, str(port)],
            check=False,
        )
        assert result.returncode == expected, (target, source, port, result.returncode)

    run("dpkg", "-i", package)
    run("systemctl", "is-active", "--quiet", TIMER)
    run("nft", "add", "table", "inet", "unrelated")
    config = ("--public-interface", "public0", "--ssh-port", "22222", "--allow-country", "AU",
              "--exempt-hosting", V4[1] + "/32", "--exempt-hosting", V6[1] + "/128")
    run(CLI, "configure", *config, "--check")
    assert not CONFIG.exists()
    assert subprocess.run(["nft", "list", "table", *TABLE], capture_output=True).returncode != 0

    code = """
import socket, sys
with socket.create_connection((sys.argv[1], 22222), 3, (sys.argv[2], 0)) as sock:
    print('ready', flush=True)
    sys.stdin.readline()
    sock.sendall(b'test')
    assert sock.recv(4) == b'test'
"""
    with subprocess.Popen(
        ["ip", "netns", "exec", CLIENT, sys.executable, "-c", code, TARGETS[0], V4[0]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as established:
        try:
            assert established.stdout.readline().strip() == "ready"
            run(CLI, "configure", *config)
            for target, sources in zip(TARGETS, (V4, V6)):
                for source, expected in zip(sources, (42, 0, 0, 42)):
                    connect(target, source, 22222, expected)
                connect(target, sources[0], 22443, 0)
            with socket.create_connection(("127.0.0.1", 22222), 1):
                pass
            established.stdin.write("\n")
            established.stdin.flush()
            assert established.wait(timeout=5) == 0
        finally:
            if established.poll() is None:
                established.kill()

    active = (STATE / "active.json").read_bytes()
    rules = table()
    feed = fixture.read_bytes()
    fixture.write_bytes(b"invalid feed")
    assert subprocess.run([CLI, "refresh"], check=False).returncode != 0
    fixture.write_bytes(feed)
    assert (STATE / "active.json").read_bytes() == active
    assert table() == rules
    run("dpkg", "--remove", "ssh-hosting-filter")
    assert CONFIG.exists()
    assert subprocess.run(["nft", "list", "table", *TABLE], capture_output=True).returncode != 0
    run("nft", "list", "table", "inet", "unrelated")
    run("dpkg", "--purge", "ssh-hosting-filter")
    assert not CONFIG.exists()


def migration(package, installer, server, disabled):
    run("bash", installer, "--public-interface", "lo", "--ssh-port", "2222", "--allow-country", "AU")
    if disabled:
        run("systemctl", "disable", "--now", TIMER)
    override = Path(f"/etc/systemd/system/{REFRESH}.d/local.conf")
    override.parent.mkdir()
    override.write_text("[Service]\nUMask=0077\n")
    config = CONFIG.read_bytes()
    old = STATE / "snapshots.json"
    snapshot = old.read_bytes()
    live = table()
    server.shutdown()
    server.server_close()

    # A rejected import leaves the old launcher and live policy available for a retry.
    old.write_bytes(b"invalid snapshot")
    assert subprocess.run(["dpkg", "-i", package], check=False).returncode != 0
    assert Path("/usr/local/sbin/ssh-hosting-filter").is_file()
    assert table() == live
    old.write_bytes(snapshot)
    run("dpkg", "--configure", "ssh-hosting-filter")
    assert CONFIG.read_bytes() == config
    assert (STATE / "v1" / "snapshots.json").read_bytes() == snapshot
    assert not Path("/usr/local/sbin/ssh-hosting-filter").exists()
    assert not Path("/usr/local/lib/ssh-hosting-filter/apply.py").exists()
    assert table() == live
    run("systemctl", "is-enabled", "--quiet", BOOT)
    for query in ("is-enabled", "is-active"):
        status = subprocess.run(["systemctl", query, "--quiet", TIMER], check=False)
        assert (status.returncode == 0) != disabled
    assert run("systemctl", "show", "-p", "UMask", "--value", REFRESH, capture_output=True).stdout == b"0077\n"

    run(CLI, "remove-table")
    run("systemctl", "restart", BOOT)
    assert table() == live
    run("dpkg", "--purge", "ssh-hosting-filter")
    assert override.exists()
    assert not (STATE / "v1").exists()


if __name__ == "__main__":
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    assert not CONFIG.exists()
    with tempfile.TemporaryDirectory() as temp:
        server, fixture = setup_feed(Path(temp))
        with server:
            with ExitStack() as cleanup:
                traffic(cleanup, sys.argv[1], fixture)
            migration(sys.argv[1], sys.argv[2], server, "--disabled" in sys.argv)
