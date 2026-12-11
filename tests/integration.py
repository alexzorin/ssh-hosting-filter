"""Exercise real nftables and TCP traffic in isolated Linux namespaces."""
import contextlib
from pathlib import Path
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import apply

SERVER = """
import socket, sys, threading
def handle(client):
    with client:
        while data := client.recv(1024):
            client.sendall(data)
def listen(server):
    while True:
        threading.Thread(target=handle, args=(server.accept()[0],), daemon=True).start()
for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    for port in (22, 443):
        server = socket.socket(family)
        if family == socket.AF_INET6:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        server.bind((address, port))
        server.listen()
        threading.Thread(target=listen, args=(server,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""
CLIENT = """
import socket, sys
source, target, port = sys.argv[1:]
try:
    with socket.create_connection((target, int(port)), 1, (source, 0)) as conn:
        print("connected", flush=True)
        for line in sys.stdin.buffer:
            conn.sendall(line)
            print(conn.recv(1024).decode().strip(), flush=True)
except TimeoutError:
    sys.exit(42)
"""


def call(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def main():
    token = uuid.uuid4().hex[:7]
    host, client = f"sshf-h-{token}", f"sshf-c-{token}"
    with contextlib.ExitStack() as cleanup:
        for ns in (host, client):
            call("ip", "netns", "add", ns)
            cleanup.callback(call, "ip", "netns", "del", ns)
            call("ip", "-n", ns, "link", "set", "lo", "up")

        def wiring(label, index, sources):
            host_if, client_if = f"h{label}", f"c{label}"
            call("ip", "-n", host, "link", "add", host_if, "type", "veth",
                 "peer", "name", client_if, "netns", client)
            targets = (f"10.66.{index}.1", f"fd00:{index}::1")
            for ns, interface in ((host, host_if), (client, client_if)):
                call("ip", "-n", ns, "link", "set", interface, "up")
            for target in targets:
                ipv6 = ":" in target
                call("ip", "-n", host, "addr", "add", target + ("/64" if ipv6 else "/24"),
                     "dev", host_if, *(["nodad"] if ipv6 else []))
                call("ip", "-n", client, "route", "add", target, "dev", client_if)
            for source in sources:
                ipv6 = ":" in source
                call("ip", "-n", client, "addr", "add", source + ("/128" if ipv6 else "/32"),
                     "dev", client_if, *(["nodad"] if ipv6 else []))
                call("ip", "-n", host, "route", "add", source, "dev", host_if)
            return targets

        sources = ("1.1.1.1", "1.1.1.2", "1.1.1.3", "8.8.8.8",
                   "2404:6800::1", "2404:6800::2", "2404:6800::3", "2606:4700::1")
        targets = wiring("pub", 1, sources)
        private = ("9.9.9.9", "2606:4700::2")
        private_targets = wiring("priv", 2, private)

        def nft(*args, **kwargs):
            return call("ip", "netns", "exec", host, "nft", *args, **kwargs)

        apply.run = lambda executable, *args, **kwargs: nft(*args, **kwargs)
        nft("add", "table", "inet", "existing")
        existing = nft("list", "table", "inet", "existing", capture_output=True).stdout

        def process(ns, code, *args):
            proc = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable,
                                     "-u", "-c", code, *args], text=True,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            cleanup.callback(proc.wait)
            cleanup.callback(proc.terminate)
            return proc

        server = process(host, SERVER)
        assert server.stdout.readline().strip() == "ready"

        scope = dict(public_interfaces=["hpub"], ssh_port=22, allow_country="AU",
                     hosting_exemptions=[sources[1] + "/32", sources[3] + "/32",
                                         sources[5] + "/128", sources[7] + "/128"])
        data = dict(hosting=dict(ipv4=[[sources[0], sources[1]]], ipv6=[[sources[4], sources[5]]]),
                    countries={"AU": dict(ipv4=[[sources[0], sources[2]]],
                                          ipv6=[[sources[4], sources[6]]])})
        apply.transaction(None, apply.render(scope, data))

        def check(source, target, expected, port="22"):
            proc = process(client, CLIENT, source, target, port)
            proc.stdin.close()
            assert proc.wait(timeout=4) == expected, (source, target, port)

        established = process(client, CLIENT, sources[2], targets[0], "22")
        assert established.stdout.readline().strip() == "connected"
        try:
            apply.transaction(apply.live(), "invalid nft syntax")
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("invalid nft candidate accepted")
        for offset, target in zip((0, 4), targets):
            for index, expected in enumerate((42, 0, 0, 42)):
                check(sources[offset + index], target, expected)
            check(sources[offset], target, 0, "443")
        for source, target in zip(private, private_targets):
            check(source, target, 0)
        assert nft("list", "table", "inet", "existing", capture_output=True).stdout == existing

        # Block the established connection's source for all future connections.
        data["hosting"]["ipv4"][0][1] = sources[2]
        apply.transaction(apply.live(), apply.render(scope, data))
        check(sources[2], targets[0], 42)
        established.stdin.write("survived\n")
        established.stdin.flush()
        assert established.stdout.readline().strip() == "survived"
        scope["allow_country"] = None
        apply.transaction(apply.live(), apply.render(scope, data))
        check(sources[3], targets[0], 0)
        check(sources[7], targets[1], 0)
        print("IPv4 and IPv6 namespace checks passed")


if __name__ == "__main__":
    main()
