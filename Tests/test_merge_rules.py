import io
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import yaml

from Scripts import merge_rules as merger


class MergeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "Config").mkdir()
        self.out = self.root / "Rule"
        self.a = self.out / "A.list"
        self.rules = [f"DOMAIN,{i}.example" for i in range(5)]
        self.source = self.root / "input.list"
        self.source.write_text("\n".join(self.rules))
        self.cfg = {"sources": [{"label": "A", "path": "input.list"}]}
        self.build()

    def build(self):
        (self.root / "Config/rule-sources.yaml").write_text(yaml.safe_dump(self.cfg))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            merger.main(self.root)

    def test_unchanged_preserves_existing_header_and_bytes(self):
        old = "# generated: old timestamp\n" + "\n".join(self.rules) + "\n"
        self.a.write_text(old)
        self.build()
        self.assertEqual(self.a.read_bytes(), old.encode())

    def test_exact_exclusions_before_deduplication(self):
        self.cfg["sources"][0]["exclude"] = self.rules[:2]
        (self.root / "extra.list").write_text("\n".join(self.rules + self.rules))
        self.cfg["sources"].extend([
            {"label": "A", "path": "extra.list"},
            {"label": "B", "path": "extra.list"},
        ])
        self.cfg["exclude"] = {"A": [self.rules[0]]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules[2:] + [self.rules[1]])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], self.rules)

    def test_no_substring_or_wildcard_expansion(self):
        self.source.write_text("DOMAIN-SUFFIX,example.com\nDOMAIN,sub.example.com\n"
                               "DOMAIN-WILDCARD,*.example.com\n")
        self.cfg["exclude"] = {"A": ["DOMAIN-WILDCARD,*.example.com"]}
        self.cfg["options"] = {"max_drop_percent": 100}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:],
                         ["DOMAIN-SUFFIX,example.com", "DOMAIN,sub.example.com"])

    def test_bad_source_preserves_previous_files(self):
        before = self.a.read_bytes()
        self.cfg["sources"].append({"label": "A", "path": "bad.list"})
        for data in (None, "", "# empty", "<html>error</html>", "DOMAIN,", "DOMAIN,x\nerror"):
            with self.subTest(data=data):
                if data is not None:
                    (self.root / "bad.list").write_text(data)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertEqual(self.a.read_bytes(), before)

    def test_large_drop_stops_entire_batch(self):
        self.cfg["sources"].append({"label": "B", "path": "input.list"})
        self.build()
        before = {p: p.read_bytes() for p in self.out.iterdir()}
        self.cfg["exclude"] = {"A": self.rules[:1], "B": self.rules[:2]}
        with self.assertRaisesRegex(ValueError, "B: 5 -> 3"):
            self.build()
        self.assertEqual({p: p.read_bytes() for p in self.out.iterdir()}, before)

    def test_invalid_config_and_empty_output_are_rejected(self):
        before = self.a.read_bytes()
        self.cfg["options"] = {"max_drop_percent": 100}
        for value in ({"A": self.rules}, {"typo": []}, {"A": self.rules[0]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.cfg["exclude"] = value
                self.build()
        self.cfg = {"sources": [], "options": {"delete_orphan_outputs": True}}
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(self.a.read_bytes(), before)

    def test_ipv6_and_comments(self):
        rule = "IP-CIDR6,2001:db8::/32,no-resolve"
        src = {"allow_types": ["IP-CIDR6"], "trim_inline_comments": True}
        text = "\ufeff# header\nDOMAIN,x\n" + rule + " # comment"
        self.assertEqual(merger.source_rules(text, src, True), [rule])

    @patch("Scripts.merge_rules.time.sleep")
    @patch("Scripts.merge_rules.urllib.request.urlopen")
    def test_retry_exhaustion_preserves_files(self, urlopen, sleep):
        before = self.a.read_bytes()
        self.cfg["sources"].append({"label": "A", "url": "https://example.org/a"})
        urlopen.side_effect = URLError("offline")
        with self.assertRaises(RuntimeError):
            self.build()
        self.assertEqual(urlopen.call_count, 4)
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual(self.a.read_bytes(), before)

    @patch("Scripts.merge_rules.time.sleep")
    @patch("Scripts.merge_rules.urllib.request.urlopen")
    def test_recovers_after_timeout(self, urlopen, sleep):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.headers.get_content_charset.return_value = "utf-8"
        response.read.return_value = b"DOMAIN,extra.example"
        urlopen.side_effect = [TimeoutError(), response]
        self.cfg["sources"].append({"label": "A", "url": "https://example.org/a"})
        self.build()
        self.assertIn("DOMAIN,extra.example", self.a.read_text())
        sleep.assert_called_once_with(1)
