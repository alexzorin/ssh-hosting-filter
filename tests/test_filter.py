import datetime as dt
import gzip
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import apply
import feed
import generate

NOW = dt.datetime(2026, 12, 12, tzinfo=dt.timezone.utc)
V4 = [["1.1.1.1", "1.1.1.2"]]
V6 = [["2404:6800::1", "2404:6800::2"]]


def fixture():
    return dict(schema_version=1, generated_at="2026-12-12T00:00:00Z",
                sources={"test": {}}, hosting=dict(ipv4=V4, ipv6=V6),
                countries={"AU": dict(ipv4=V4, ipv6=V6)})


class Generator(unittest.TestCase):
    def test_reject_invalid_inputs(self):
        for value in (b"bad", b"2404::/48", b"100.64.0.0/10", b"224.0.0.0/24", b"1.0.0.0/7"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                generate.hosting(value, 4)
        with self.assertRaises(ValueError):
            generate.australia(gzip.compress(b"1.1.1.2,1.1.1.1,AU\n"))
        with patch.object(generate, "CSV_LIMIT", 8), self.assertRaises(ValueError):
            generate.australia(gzip.compress(b"1.1.1.1,1.1.1.2,AU\n"))

    def test_normalize(self):
        canonical = [["1.1.1.0", "1.1.1.3"]]
        self.assertEqual(generate.hosting(b"1.1.1.2/31\n1.1.1.0/30\n1.1.1.0/30", 4), canonical)
        self.assertEqual(generate.serialize(fixture()), generate.serialize(fixture()))
        self.assertIn(b'["1.1.1.1", "1.1.1.2"]', generate.serialize(fixture()))

    def test_fallback_only_404(self):
        with patch.object(generate, "download", side_effect=[FileNotFoundError, b"ok"]) as download:
            self.assertEqual(generate.country_release(NOW), ("2026-11", b"ok"))
            self.assertIn("2026-12", download.call_args_list[0].args[0])
        with patch.object(generate, "download", side_effect=ValueError) as download:
            with self.assertRaises(ValueError):
                generate.country_release(NOW)
            download.assert_called_once()

    def test_reject_empty_publication_and_large_coverage_change(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "feed.json"
            with patch.object(generate, "build", return_value=dict(fixture(), hosting={
                "ipv4": generate.hosting(b"", 4), "ipv6": V6,
            })), self.assertRaises(ValueError):
                generate.publish(path, NOW)
            self.assertFalse(path.exists())
            previous = generate.serialize(fixture())
            path.write_bytes(previous)
            expanded = dict(fixture(), hosting={"ipv4": [["1.1.1.0", "1.1.1.255"]], "ipv6": V6})
            with patch.object(generate, "build", return_value=expanded), self.assertRaisesRegex(ValueError, "coverage"):
                generate.publish(path, NOW)
            self.assertEqual(path.read_bytes(), previous)

    def test_keep_previous(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "feed.json"
            previous = generate.serialize(fixture())
            path.write_bytes(previous)
            with patch.object(generate, "build", side_effect=ValueError), self.assertRaises(ValueError):
                generate.publish(path, NOW)
            self.assertEqual(path.read_bytes(), previous)


class Updater(unittest.TestCase):
    def test_feed_validation(self):
        for key, value in (("schema_version", True), ("schema_version", 2),
                           ("generated_at", "2026-11-01T00:00:00Z"),
                           ("generated_at", "bad"), ("hosting", {"ipv4": V4}),
                           ("hosting", {"ipv4": [], "ipv6": V6}),
                           ("hosting", {"ipv4": V4 * 2, "ipv6": V6})):
            with self.subTest(key=key, value=value), self.assertRaises((ValueError, KeyError)):
                feed.validate(generate.serialize(dict(fixture(), **{key: value})), NOW)

    def test_config_validation(self):
        with patch.object(apply.socket, "if_nameindex", return_value=[(1, "eth0")]):
            valid = dict(apply.DEFAULT, public_interfaces=["eth0"])
            self.assertEqual(apply.config(valid), valid)
            for overrides in ({"public_interfaces": ["missing"]}, {"ssh_port": 0},
                              {"ssh_port": 65536}, {"ssh_port": True}):
                with self.assertRaises(ValueError):
                    apply.config(dict(valid, **overrides))

    def test_runtime_failure_and_unchanged(self):
        old = {"current": {"rules": "old"}, "previous": {"rules": "older"}}
        new = {"rules": "new"}
        with tempfile.TemporaryDirectory() as folder, patch.object(apply, "STATE", Path(folder)):
            path = Path(folder) / "snapshots.json"
            apply.save(path, old)
            with patch.object(apply, "transaction", side_effect=subprocess.CalledProcessError(1, "nft")):
                with self.assertRaises(subprocess.CalledProcessError):
                    apply.activate(old, "old live", new)
            self.assertEqual(apply.read(path), old)
            with patch.object(apply, "transaction") as transaction, patch.object(apply, "live", return_value="new live"):
                with patch.object(apply, "save", side_effect=OSError), self.assertRaises(OSError):
                    apply.activate(old, "old live", new)
                self.assertEqual(transaction.call_args_list[-1].args, ("new live", "old live"))
                transaction.reset_mock()
                apply.activate(old, "old live", dict(old["current"], generated_at="renewed"))
                transaction.assert_not_called()
            self.assertEqual(apply.read(path)["previous"], old["previous"])


if __name__ == "__main__":
    unittest.main()
