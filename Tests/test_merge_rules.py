import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import yaml

from Scripts import merge_rules as merger


def parsed_lines(text, src, normalize_ws):
    return merger.source_rules(text, src, normalize_ws)[1]


class MergeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "Config").mkdir()
        self.out = self.root / "Rule"
        self.a = self.out / "A.list"
        self.domains = self.out / "Domain_Set/A.list"
        self.rules = [f"DOMAIN,{i}.example" for i in range(5)]
        self.source = self.root / "input.list"
        self.source.write_text("\n".join(self.rules))
        self.cfg = {"sources": [{"label": "A", "path": "input.list"}]}
        self.build()

    def build(self):
        (self.root / "Config/rule-sources.yaml").write_text(yaml.safe_dump(self.cfg))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            merger.main(self.root)

    def statistics(self):
        return json.loads((self.out / "rule-statistics.json").read_text())

    def snapshot(self):
        return {p: p.read_bytes() for p in self.out.rglob("*") if p.is_file()}

    def test_badge_pairs_only_equal_domains_and_preserves_subscriptions(self):
        rules = ["DOMAIN,API.Example.Com.", "DOMAIN-SUFFIX,CDN.example.org.",
                 "DOMAIN,flags.test,extended-matching", "DOMAIN-SUFFIX,parent.test",
                 "DOMAIN,exact.test", "DOMAIN-SUFFIX,suffix.test", "DOMAIN-KEYWORD,other",
                 "DOMAIN-WILDCARD,*.wild.test", "IP-CIDR,192.0.2.0/24"]
        domains = ["api.example.com", ".cdn.example.org", "flags.test", "child.parent.test",
                   ".exact.test", "suffix.test", "other.test", "a.wild.test"]
        self.source.write_text("\n".join(rules))
        (self.root / "hosts").write_text("\n".join(domains))
        self.cfg["sources"] = [{"label": "Japan", "path": "input.list"},
                               {"label": "Japan", "path": "hosts"},
                               {"label": "Hong_Kong", "path": "hosts"}]
        legacy = self.out / "badges/Domain_Set_Japan.svg"
        legacy.write_text("old")
        self.build()
        self.assertFalse(legacy.exists())
        self.assertEqual(self.domain_lines(self.out / "Japan.list"), rules)
        self.assertEqual(self.domain_lines(self.out / "Domain_Set/Japan.list"), domains)
        self.assertEqual(self.statistics()["Japan"],
                         {"rule_set": 9, "domain_set": 8, "duplicates": 2, "total": 15})
        self.assertEqual(self.statistics()["Hong_Kong"],
                         {"rule_set": 0, "domain_set": 8, "duplicates": 0, "total": 8})
        self.assertIn("日本 15", (self.out / "badges/Japan.svg").read_text())
        before = self.snapshot()
        self.build()
        self.assertEqual(before, self.snapshot())

    def test_statistics_pair_rows_one_to_one_when_deduplication_is_disabled(self):
        self.cfg["options"] = {"deduplicate": False}
        self.source.write_text("DOMAIN,a.test\nDOMAIN,a.test\nDOMAIN,b.test\nDOMAIN,c.test\nDOMAIN,c.test")
        self.cfg["custom_rules"] = {"A": ["a.test", "b.test", "b.test", "c.test", "c.test"]}
        self.build()
        self.assertEqual(self.statistics()["A"],
                         {"rule_set": 5, "domain_set": 5, "duplicates": 4, "total": 6})
        self.assertEqual(len(self.domain_lines(self.a)), 5)
        self.assertEqual(len(self.domain_lines(self.domains)), 5)

    def test_statistics_follow_both_formats_and_actual_publication_dates(self):
        self.a.write_text("# generated: 2026-01-01T01:00:00Z\nDOMAIN,one.test\n")
        self.domains.parent.mkdir(exist_ok=True)
        self.domains.write_text("# generated: 2026-02-01T02:00:00Z\nONE.TEST.\n")
        merger.update_badges(self.out)
        self.assertEqual(self.statistics()["A"]["duplicates"], 1)
        self.assertIn("2026-02-01 10:00 UTC+8", (self.out / "badges/updated.svg").read_text())
        self.domains.unlink()
        merger.update_badges(self.out)
        self.assertEqual(self.statistics()["A"],
                         {"rule_set": 1, "domain_set": 0, "duplicates": 0, "total": 1})
        self.assertIn("2026-01-01 09:00 UTC+8", (self.out / "badges/updated.svg").read_text())

    def test_statistics_remove_only_retired_label_badges(self):
        badges = self.out / "badges"
        self.assertTrue((badges / "A.svg").exists())
        (badges / "Ads_Auto_Exclude.svg").write_text("independent")
        self.cfg["sources"][0]["label"] = "HTTPDNS"
        self.cfg["options"] = {"delete_orphan_outputs": True}
        self.build()
        self.assertNotIn("A", self.statistics())
        self.assertFalse((badges / "A.svg").exists())
        self.assertEqual((badges / "Ads_Auto_Exclude.svg").read_text(), "independent")
        self.assertIn("HTTPDNS 5", (badges / "HTTPDNS.svg").read_text())

    def test_badges_count_rules_and_use_latest_beijing_time(self):
        self.a.unlink()  # Use only the fixed timestamps below.
        for label, stamp in [("Japan", "2026-02-01T17:30:00Z"),
                             ("HTTPDNS", "2026-02-01T10:00:00Z"),
                             ("Hong_Kong", "2026-02-01T08:00:00Z")]:
            (self.out / f"{label}.list").write_text(
                f"# generated: {stamp}\n# count: 999\n\nDOMAIN,one.example\nDOMAIN,two.example\n")
        merger.update_badges(self.out)
        badges = self.out / "badges"

        def title(name):
            return ET.parse(badges / f"{name}.svg").getroot().get("aria-label")

        self.assertEqual(title("Japan"), "日本 2")
        self.assertEqual(title("Hong_Kong"), "香港 2")
        self.assertEqual(title("HTTPDNS"), "HTTPDNS 2")
        self.assertEqual(title("updated"), "最后更新 2026-02-02 01:30 UTC+8")
        before = {p: p.read_bytes() for p in badges.iterdir()}
        merger.update_badges(self.out)
        self.assertEqual({p: p.read_bytes() for p in badges.iterdir()}, before)

    def test_badges_follow_successful_publications_only(self):
        self.cfg["sources"][0]["label"] = "Japan"
        self.build()
        badges = self.out / "badges"
        self.assertIn("日本 5", (badges / "Japan.svg").read_text())
        self.cfg["custom_rules"] = {"Japan": ["DOMAIN,new.example"]}
        self.build()
        self.assertIn("日本 6", (badges / "Japan.svg").read_text())
        before = {p: p.read_bytes() for p in badges.iterdir()}
        self.source.write_text("\n".join(self.rules[:3]))
        with self.assertRaisesRegex(ValueError, "Japan .*5 -> 3"):
            self.build()
        self.assertEqual({p: p.read_bytes() for p in badges.iterdir()}, before)

    def test_unchanged_preserves_existing_header_and_bytes(self):
        old = "# generated: old timestamp\n" + "\n".join(self.rules) + "\n"
        self.a.write_text(old)
        self.build()
        self.assertEqual(self.a.read_bytes(), old.encode())

    def test_same_network_prefers_no_resolve_in_either_order(self):
        for plain, marked in (
            ("IP-CIDR,192.0.2.0/24", "IP-CIDR,192.0.2.0/24,no-resolve"),
            ("IP-CIDR6,2001:0db8::/32,extended-matching", "IP-CIDR6,2001:db8::/32, NO-RESOLVE ,extended-matching"),
        ):
            for first, last in ((plain, marked), (marked, plain)):
                with self.subTest(first=first, last=last):
                    self.assertEqual(merger.deduplicate_rules([first, self.rules[0], last, marked]),
                                     [marked, self.rules[0]])

    def test_dedup_keeps_distinct_networks_codes_asns_and_domain_flags(self):
        keep = ["IP-CIDR,192.0.2.0/25,no-resolve", "IP-CIDR,192.0.2.128/25",
                "IP-CIDR6,2001:db8::/33", "IP-CIDR6,2001:db8:8000::/33,no-resolve",
                "IP-ASN,12345", "IP-ASN,12346,no-resolve", "GEOIP,CN", "GEOIP,HK",
                "DOMAIN,example.com", "DOMAIN,example.com,extended-matching"]
        self.assertEqual(merger.deduplicate_rules(keep + keep), keep)

    def test_domain_suffix_covers_apex_and_nested_domains_in_either_order(self):
        parent = "DOMAIN-SUFFIX, Example.COM # keep"
        children = ["DOMAIN,example.com", "DOMAIN,api.EXAMPLE.com.",
                    "DOMAIN-SUFFIX,shop.example.com", "DOMAIN-SUFFIX,img.shop.example.com",
                    "DOMAIN,a.b.c.example.com // child"]
        for lines in ([parent] + children, children + [parent]):
            with self.subTest(lines=lines):
                self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_domain_coverage_respects_labels_types_and_matching_flags(self):
        keep = ["DOMAIN-SUFFIX,example.com", "DOMAIN,notexample.com",
                "DOMAIN-SUFFIX,otherexample.com", "DOMAIN,example.com.org",
                "DOMAIN-KEYWORD,sub.example.com", "DOMAIN-WILDCARD,*.otherexample.net",
                "DOMAIN,other.org", "DOMAIN,api.other.org",
                "DOMAIN,api.example.com,extended-matching",
                "DOMAIN-SUFFIX,shop.example.com,extended-matching"]
        child = "DOMAIN,img.shop.example.com,extended-matching"
        self.assertEqual(merger.deduplicate_rules([child] + keep + keep), keep)
        self.assertEqual(merger.deduplicate_rules(["DOMAIN,a.test", "DOMAIN-SUFFIX,test"]),
                         ["DOMAIN-SUFFIX,test"])

    def test_suffix_covers_wildcards_with_fixed_final_labels_in_either_order(self):
        suffix = "DOMAIN-SUFFIX,Example.COM # keep"
        covered = ["DOMAIN-WILDCARD,*.example.com", "DOMAIN-WILDCARD,cdn-?.eu.EXAMPLE.com.",
                   "DOMAIN-WILDCARD,*api*.shop.example.com // note",
                   "DOMAIN-WILDCARD,[ab].example.com", "DOMAIN-WILDCARD,*.[eE]xample.com",
                   "DOMAIN-WILDCARD,example.com"]
        for lines in ([suffix] + covered, covered + [suffix]):
            with self.subTest(lines=lines):
                self.assertEqual(merger.deduplicate_rules(lines), [suffix])

    def test_suffix_requires_complete_wildcard_coverage_and_compatible_flags(self):
        keep = ["DOMAIN-SUFFIX,example.com", "DOMAIN-WILDCARD,*xexample.com",
                "DOMAIN-WILDCARD,?example.com", "DOMAIN-WILDCARD,*.notexample.com",
                "DOMAIN-WILDCARD,*.example.com.*", "DOMAIN-WILDCARD,example.com*",
                "DOMAIN-WILDCARD,*.ex[ab]mple.com", "DOMAIN-WILDCARD,*.example.c?m",
                "DOMAIN-WILDCARD,*.example.com,extended-matching"]
        self.assertEqual(merger.deduplicate_rules(keep + keep), keep)
        marked = "DOMAIN-SUFFIX,example.com,extended-matching"
        self.assertEqual(merger.deduplicate_rules([keep[-1], marked]), [marked])

    def test_wildcard_covers_exact_hosts_and_entire_child_suffixes(self):
        parent = "DOMAIN-WILDCARD, *.Example.COM # keep"
        children = ["DOMAIN,API.example.com.", "DOMAIN,deep.shop.example.com",
                    "DOMAIN-SUFFIX,shop.example.com", "DOMAIN-SUFFIX,deep.shop.example.com"]
        for lines in ([parent] + children, children + [parent]):
            with self.subTest(lines=lines):
                self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_wildcard_must_cover_apex_and_arbitrary_subdomains(self):
        suffix = "DOMAIN-SUFFIX,example.com"
        for pattern in ("*.example.com", "example.com", "api-?.example.com"):
            # The suffix already covers the wildcard, so never delete both.
            self.assertEqual(merger.deduplicate_rules(["DOMAIN-WILDCARD," + pattern, suffix]), [suffix])
        for pattern in ("example.*", "exa*ple.com", "?xample.com", "[ae]xample.com"):
            wildcard = "DOMAIN-WILDCARD," + pattern
            rules = [wildcard, suffix, "DOMAIN,example.com"]
            self.assertEqual(merger.deduplicate_rules(rules), [wildcard, suffix])
        for pattern in ("*example.com", "*exa*ple.com", "?*ample.com"):
            wildcard = "DOMAIN-WILDCARD," + pattern
            self.assertEqual(merger.deduplicate_rules([suffix, wildcard]), [wildcard])

    def test_wildcard_full_host_matching_and_flags(self):
        pattern = "DOMAIN-WILDCARD,cdn-[a-c]?.example.com"
        keep = [pattern, "DOMAIN,cdn-z1.example.com", "DOMAIN,cdn-a.example.com",
                "DOMAIN-WILDCARD,[^a].other.net", "DOMAIN,a.other.net",
                "DOMAIN,sub.cdn-a1.example.com", "DOMAIN,cdn-a1.example.com.org",
                "DOMAIN,cdn-a1.example.com,extended-matching"]
        self.assertEqual(merger.deduplicate_rules(keep + ["DOMAIN,cdn-B1.example.com"]), keep)
        marked = "DOMAIN-WILDCARD,*example.com,extended-matching"
        suffix = "DOMAIN-SUFFIX,shop.example.com,extended-matching"
        plain = "DOMAIN-WILDCARD,*example.com"
        self.assertEqual(merger.deduplicate_rules([suffix, plain]), [suffix, plain])
        self.assertEqual(merger.deduplicate_rules([suffix, keep[-1], marked]), [marked])

    def assert_regional_domain_coverage(self, parent, children=None):
        if children is None:
            children = ["DOMAIN,api.example.com", "DOMAIN-SUFFIX,shop.example.com",
                        "DOMAIN-WILDCARD,cdn-?.example.com"]
        self.source.write_text("\n".join(self.rules + children))
        self.cfg["sources"].append({"label": "B", "path": "input.list"})
        self.cfg["custom_rules"] = {"A": [parent]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [parent])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], self.rules + children)
        self.cfg["exclude"] = {"A": [parent]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + children)
        del self.cfg["exclude"]
        self.cfg["options"] = {"deduplicate": False}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + children + [parent])

    def test_domain_coverage_is_regional_after_exclusions_and_optional(self):
        self.assert_regional_domain_coverage("DOMAIN-SUFFIX,example.com")

    def test_wildcard_coverage_is_regional_after_exclusions_and_optional(self):
        wildcard = "DOMAIN-WILDCARD,*tiktok*.akamaized.net"
        children = ["DOMAIN,p16-tiktokcdn-com.akamaized.net", "DOMAIN-SUFFIX,tiktok.akamaized.net"]
        self.assert_regional_domain_coverage(wildcard, children)

    def test_wildcard_pruning_is_regional_after_exclusions_and_optional(self):
        self.assert_regional_domain_coverage("DOMAIN-WILDCARD,*.example.com", [
            "DOMAIN-WILDCARD,cdn-?.example.com", "DOMAIN-WILDCARD,*.img.example.com"])

    def test_wildcard_inclusion_in_either_order(self):
        for broad, narrow in [
            ("*.Example.COM", "*.cdn.example.com."),
            ("*tiktok*.akamaized.net", "p??-TikTok*cdn*.akamaized.net"),
            ("cdn-*.example.com", "cdn-?.example.com"),
            ("cdn-?.example.com", "cdn-[ab].example.com"),
            ("cdn-[a-z]*.net", "cdn-[d-f]?.net"),
            ("*ab*cd*", "*ab?*cd?.org"),
        ]:
            parent = "DOMAIN-WILDCARD," + broad + " # keep"
            child = "DOMAIN-WILDCARD," + narrow
            for lines in ([parent, child], [child, parent]):
                with self.subTest(lines=lines):
                    self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_partial_wildcard_overlap_is_not_coverage(self):
        for left, right in [("api*.net", "*cdn.net"), ("a?*.net", "a*.net.uk"),
                            ("[a-c]*.net", "[b-d]*.net"), ("a*b*.net", "a*c*.net"),
                            ("*ab*.net", "*a?b*.net"), ("*.example.com", "*example.org")]:
            pair = ["DOMAIN-WILDCARD," + pattern for pattern in (left, right)]
            with self.subTest(pair=pair):
                self.assertEqual(merger.deduplicate_rules(pair), pair)
        # Treating the child as a literal string would incorrectly match '?'.
        self.assertFalse(merger.wildcard_covers("a?b", "a*b"))
        self.assertFalse(merger.wildcard_covers("a?*b", "a*b"))

    def test_equivalent_wildcards_keep_first_and_respect_flags(self):
        first = "DOMAIN-WILDCARD,?*.Example.com # first"
        second = "DOMAIN-WILDCARD,**?.example.com // second"
        for a, b in [(first, second), (second, first)]:
            self.assertEqual(merger.deduplicate_rules([a, b, a]), [a])
        broad = "DOMAIN-WILDCARD,*.example.com"
        marked = "DOMAIN-WILDCARD,api*.example.com,extended-matching"
        self.assertEqual(merger.deduplicate_rules([broad, marked]), [broad, marked])
        stronger = broad + ",extended-matching"
        self.assertEqual(merger.deduplicate_rules([broad, marked, stronger]), [stronger])

    def test_wildcard_chain_preserves_order_and_still_covers_domains(self):
        parent = "DOMAIN-WILDCARD,*cdn*.example.com"
        keep = [self.rules[0], parent, self.rules[1]]
        rules = ["DOMAIN-WILDCARD,api-?cdn.x.example.com", self.rules[0], parent,
                 "DOMAIN-WILDCARD,api-*cdn.*.example.com", "DOMAIN,api-1cdn.x.example.com",
                 self.rules[1], "DOMAIN-SUFFIX,cdn.x.example.com"]
        self.assertEqual(merger.deduplicate_rules(rules), keep)
        self.assertEqual(merger.deduplicate_rules(keep), keep)

    def test_keywords_prune_substring_chains_in_either_order(self):
        parent = "DOMAIN-KEYWORD, TiKTok # keep"
        children = ["DOMAIN-KEYWORD,TikTokCDN", "DOMAIN-KEYWORD,p16-tiktokcdn-com",
                    "DOMAIN-KEYWORD,api.tiktok", "DOMAIN-KEYWORD,xxTIKTOKyy"]
        for lines in ([parent] + children, children + [parent]):
            with self.subTest(lines=lines):
                self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_equivalent_keywords_keep_first_line_and_original_order(self):
        first, second = "DOMAIN-KEYWORD,News # original", "DOMAIN-KEYWORD,news // alias"
        for a, b in [(first, second), (second, first)]:
            rules = ["DOMAIN-KEYWORD,newsroom", self.rules[0], a, "DOMAIN-KEYWORD,ab", b]
            self.assertEqual(merger.deduplicate_rules(rules), rules[1:4])

    def test_keyword_pruning_respects_matching_parameters(self):
        plain = "DOMAIN-KEYWORD,foo"
        narrow = "DOMAIN-KEYWORD,foobar,extended-matching"
        marked = "DOMAIN-KEYWORD,FOO,EXTENDED-MATCHING // keep"
        self.assertEqual(merger.deduplicate_rules([plain, narrow]), [plain, narrow])
        for lines in ([plain, narrow, marked], [marked, narrow, plain]):
            self.assertEqual(merger.deduplicate_rules(lines), [marked])

    def test_keyword_substrings_are_literal_and_partial_overlap_is_kept(self):
        keep = ["DOMAIN-KEYWORD,foo.", "DOMAIN-KEYWORD,fooXbar", "DOMAIN-KEYWORD,barge",
                "DOMAIN-KEYWORD,a*b", "DOMAIN-KEYWORD,axb", "DOMAIN-KEYWORD,a?b"]
        covered = ["DOMAIN-KEYWORD,cdn.foo.bar", "DOMAIN-KEYWORD,za*bz", "DOMAIN-KEYWORD,za?bz"]
        self.assertEqual(merger.deduplicate_rules(covered + keep), keep)

    def test_keyword_pruning_is_regional_after_exclusions_and_optional(self):
        self.assert_regional_domain_coverage("DOMAIN-KEYWORD,tiktok",
                                             ["DOMAIN-KEYWORD,tiktokcdn", "DOMAIN-KEYWORD,api.tiktok"])

    def test_wildcard_covers_keywords_with_arbitrary_surrounding_text(self):
        for pattern in ("*TiK*ToK*", "*tik?ok*", "*tik[st]ok*", "?*ikto*?", "?*?"):
            parent = "DOMAIN-WILDCARD," + pattern + " # keep"
            children = ["DOMAIN-KEYWORD,tiktok", "DOMAIN-KEYWORD,API.TikTokCDN"]
            for lines in ([parent] + children, children + [parent]):
                with self.subTest(lines=lines):
                    self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_equivalent_keyword_and_wildcard_keep_only_wildcard(self):
        wildcard = "DOMAIN-WILDCARD,*TikTok*"
        keyword = "DOMAIN-KEYWORD,tiktok"
        for pair in ([wildcard, keyword], [keyword, wildcard]):
            rules = pair + ["DOMAIN-WILDCARD,*tiktok*.net", "DOMAIN-KEYWORD,tiktokcdn",
                            "DOMAIN,api.tiktok.net", "DOMAIN-SUFFIX,tiktok.com"]
            self.assertEqual(merger.deduplicate_rules(rules), [wildcard])

    def test_wildcard_matching_word_alone_does_not_prove_coverage(self):
        keyword = "DOMAIN-KEYWORD,tiktok"
        for pattern in ("tik*tok", "*tik?ok", "tik?ok*", "*tik*tok*.net", "*tik[^a]ok*", "*tik?tok*"):
            pair = [keyword, "DOMAIN-WILDCARD," + pattern]
            with self.subTest(pair=pair):
                self.assertEqual(merger.deduplicate_rules(pair), pair)

    def test_wildcard_keyword_coverage_respects_literal_characters_and_flags(self):
        wildcard = "DOMAIN-WILDCARD,*a?b*"
        for word in ("a.b", "a*b", "a?b"):
            keyword = "DOMAIN-KEYWORD," + word
            marked = keyword + ",extended-matching"
            stronger = wildcard + ",EXTENDED-MATCHING"
            self.assertEqual(merger.deduplicate_rules([keyword, wildcard]), [wildcard])
            self.assertEqual(merger.deduplicate_rules([marked, wildcard]), [marked, wildcard])
            self.assertEqual(merger.deduplicate_rules([marked, stronger]), [stronger])
        keep = ["DOMAIN-KEYWORD,a[b]c", "DOMAIN-WILDCARD,*a?c*"]
        self.assertEqual(merger.deduplicate_rules(keep), keep)

    def test_wildcard_keyword_coverage_is_regional_after_exclusions_and_optional(self):
        self.assert_regional_domain_coverage("DOMAIN-WILDCARD,*tik*tok*", [
            "DOMAIN-KEYWORD,tiktok", "DOMAIN-KEYWORD,tik-tok"])

    def test_keyword_covers_full_domain_and_suffix_in_either_order(self):
        keyword = "DOMAIN-KEYWORD, TiKTok # keep"
        children = ["DOMAIN,p16-tiktokcdn-com.example", "DOMAIN-SUFFIX,TikTokCDN.com",
                    "DOMAIN-SUFFIX,tiktok", "DOMAIN,api.tiktok.com."]
        for lines in ([keyword] + children, children + [keyword]):
            with self.subTest(lines=lines):
                self.assertEqual(merger.deduplicate_rules(lines), [keyword])

    def test_keywords_are_literal_and_only_cover_compatible_domain_rules(self):
        keep = ["DOMAIN-KEYWORD,foo.",
                "DOMAIN,fooXbar.example", "DOMAIN-SUFFIX,foobar.com",
                "DOMAIN,example.foo", "DOMAIN-WILDCARD,*.foo?bar",
                "DOMAIN,other.example # foo.bar", "IP-CIDR,192.0.2.0/24",
                "DOMAIN-KEYWORD,192.0.", "DOMAIN,foo.net,extended-matching",
                "DOMAIN-SUFFIX,foo.org,extended-matching"]
        covered = ["DOMAIN-KEYWORD,foo.bar", "DOMAIN,foo.bar", "DOMAIN-WILDCARD,*.foo.bar"]
        self.assertEqual(merger.deduplicate_rules(keep + covered), keep)
        marked = "DOMAIN-KEYWORD,foo.,extended-matching"
        self.assertEqual(merger.deduplicate_rules(keep[-2:] + [marked]), [marked])

    def test_keyword_coverage_is_regional_after_exclusions_and_optional(self):
        self.assert_regional_domain_coverage("DOMAIN-KEYWORD,ample.com")

    def test_keyword_covers_fixed_wildcard_text_in_either_order(self):
        keyword = "DOMAIN-KEYWORD, TiKTok # keep"
        covered = ["DOMAIN-WILDCARD,*tiktok*.akamaized.net",
                   "DOMAIN-WILDCARD,cdn-?.TIKTOK.example // note",
                   "DOMAIN-WILDCARD,[ab]tiktok*.test",
                   "DOMAIN-WILDCARD,tik[tT]ok.example"]
        for lines in ([keyword] + covered, covered + [keyword]):
            self.assertEqual(merger.deduplicate_rules(lines), [keyword])

    def test_keyword_must_be_guaranteed_by_the_wildcard(self):
        keep = ["DOMAIN-KEYWORD,tiktok", "DOMAIN-KEYWORD,tik*tok",
                "DOMAIN-WILDCARD,tik*tok.example", "DOMAIN-WILDCARD,tik?tok.example",
                "DOMAIN-WILDCARD,tik[tx]ok.example", "DOMAIN-WILDCARD,[tiktok].example",
                "DOMAIN-WILDCARD,*.example # tiktok", "DOMAIN-WILDCARD,*.akamaized.net",
                "DOMAIN-WILDCARD,*tiktok*.net,extended-matching"]
        # Test each wildcard separately: some are covered by other wildcards here.
        for wildcard in keep[2:]:
            group = keep[:2] + [wildcard]
            self.assertEqual(merger.deduplicate_rules(group + group), group)
        marked = "DOMAIN-KEYWORD,tiktok,extended-matching"
        self.assertEqual(merger.deduplicate_rules([keep[-1], marked]), [marked])

    def test_prune_nested_cidrs_in_either_order_without_promoting_flags(self):
        for parent, children in (
            ("IP-CIDR,192.0.2.0/24", ["IP-CIDR,192.0.2.0/25", "IP-CIDR,192.0.2.128/26",
                                     "IP-CIDR,192.0.2.191/32,no-resolve"]),
            ("IP-CIDR6,2001:db8::/32,no-resolve # keep", ["IP-CIDR6,2001:db8::/48,no-resolve",
                                                         "IP-CIDR6,2001:db8:ffff::1/128,no-resolve"]),
        ):
            for lines in ([parent] + children, children + [parent]):
                with self.subTest(lines=lines):
                    self.assertEqual(merger.deduplicate_rules(lines), [parent])

    def test_prune_after_exact_dedup_preserves_order_and_other_rules(self):
        parent = "IP-CIDR,10.0.0.0/8"
        marked = parent + ",no-resolve"
        rules = ["IP-CIDR,10.1.2.3/32", self.rules[0], parent, "GEOIP,HK",
                 "IP-CIDR,172.16.0.0/12", marked, "IP-CIDR,172.31.255.255/32"]
        self.assertEqual(merger.deduplicate_rules(rules),
                         [rules[0], self.rules[0], marked, "GEOIP,HK", "IP-CIDR,172.16.0.0/12"])

    def test_pruning_is_per_region_after_subtraction_and_can_be_disabled(self):
        children = ["IP-CIDR,192.0.2.32/27", "IP-CIDR6,2001:db8:1234::/48"]
        (self.root / "children.list").write_text("\n".join(children))
        parents = ["IP-CIDR,192.0.2.0/24", "IP-CIDR6,2001:db8::/32"]
        self.cfg["sources"].extend({"label": label, "path": "children.list"} for label in ("A", "B"))
        self.cfg["custom_rules"] = {"A": parents}
        self.cfg["options"] = {"exclude_subnets": ["A"]}
        self.cfg["exclude"] = {"A": ["IP-CIDR,192.0.2.128/25", "IP-CIDR6,2001:db8:8000::/33"]}
        remaining = ["IP-CIDR,192.0.2.0/25", "IP-CIDR6,2001:db8::/33"]
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + remaining)
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], children)
        self.cfg["options"]["deduplicate"] = False
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + children + remaining)

    def test_geoip_and_asn_prefer_no_resolve_in_either_order(self):
        for plain, marked in (
            ("GEOIP,hk,extended-matching # no-resolve", "GEOIP,HK, NO-RESOLVE ,extended-matching"),
            ("IP-ASN,064500", "IP-ASN,64500,no-resolve // keep"),
        ):
            for first, last in ((plain, marked), (marked, plain)):
                with self.subTest(first=first, last=last):
                    rules = [first, self.rules[0], last, marked]
                    self.assertEqual(merger.deduplicate_rules(rules), [marked, self.rules[0]])

    def test_asn_aliases_and_unknown_keep_the_winning_line(self):
        for first, marked in [
            ("IP-ASN,as0006949", "IP-ASN,6949,no-resolve // keep"),
            ("IP-ASN,6949", "IP-ASN,AS006949,NO-RESOLVE"),
            ("IP-ASN,unknown", "IP-ASN,UNKNOWN,no-resolve"),
            ("GEOIP,UNKNOWN", "GEOIP,unknown,no-resolve"),
        ]:
            for pair in ([first, marked], [marked, first]):
                self.assertEqual(merger.deduplicate_rules(pair), [marked])

    def test_ip_dedup_keeps_other_match_parameters_separate(self):
        rules = ["IP-ASN,AS6949,extended-matching", "IP-ASN,6949,no-resolve",
                 "GEOIP,HK,extended-matching", "GEOIP,hk,no-resolve",
                 "IP-CIDR,192.0.2.0/24", "IP-CIDR,192.0.2.0/25,extended-matching"]
        self.assertEqual(merger.deduplicate_rules(rules), rules)

    def test_no_resolve_parent_retains_dns_children_in_both_families(self):
        keep = ["IP-CIDR,10.0.0.0/8,no-resolve", "IP-CIDR,10.1.0.0/16",
                "IP-CIDR,10.2.0.0/16", "IP-CIDR6,2001:db8::/32,no-resolve",
                "IP-CIDR6,2001:db8:1::/48"]
        redundant = ["IP-CIDR,10.1.1.0/24", "IP-CIDR,10.3.0.0/16,no-resolve",
                     "IP-CIDR6,2001:db8:1::/64", "IP-CIDR6,2001:db8:2::/48,no-resolve"]
        for lines in (keep + redundant, redundant + keep):
            self.assertEqual(merger.deduplicate_rules(lines), keep)

    def test_geoip_and_asn_dedup_is_regional_and_after_exclusions(self):
        plain = ["GEOIP,HK", "IP-ASN,64500"]
        marked = [rule + ",no-resolve" for rule in plain]
        (self.root / "ip.list").write_text("\n".join(plain))
        self.cfg["sources"].extend([
            {"label": "A", "path": "ip.list"},
            {"label": "B", "path": "ip.list"},
        ])
        self.cfg["custom_rules"] = {"A": marked}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + marked)
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], plain)
        self.cfg["exclude"] = {"A": marked}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + plain)
        self.cfg["exclude"] = {}
        self.cfg["options"] = {"deduplicate": False}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + plain + marked)

    def test_cidr_dedup_is_regional_and_runs_after_exclusions(self):
        plain = "IP-CIDR,192.0.2.0/24"
        marked = plain + ",no-resolve"
        (self.root / "ips.txt").write_text("192.0.2.0/24\n")
        (self.root / "extra.conf").write_text(marked + "\n")
        self.cfg["sources"].extend([
            {"label": "A", "path": "ips.txt"},
            {"label": "A", "path": "extra.conf", "no_resolve": True},
            {"label": "B", "path": "ips.txt"},
        ])
        self.cfg["custom_rules"] = {"A": [plain, marked]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [marked])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], [plain])
        self.cfg["exclude"] = {"A": [marked]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [plain])
        self.cfg["exclude"] = {}
        self.cfg["options"] = {"deduplicate": False}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [plain, marked] * 2)

    def test_cidr_dedup_ignores_comments_and_preserves_winning_line(self):
        plain = "IP-CIDR,192.0.2.0/24 # note, no-resolve"
        preferred = "IP-CIDR,192.0.2.0/24,no-resolve # keep"
        self.assertEqual(merger.deduplicate_rules([plain, preferred]), [preferred])

    def test_regional_subnet_exclusion_splits_routes_and_keeps_flags(self):
        (self.root / "routes.list").write_text(
            "IP-CIDR,192.0.2.0/24,no-resolve\nIP-CIDR6,2001:db8::/32,no-resolve\n")
        for label in ("A", "B"):
            self.cfg["sources"].append({"label": label, "path": "routes.list", "no_resolve": True})
        excluded = ["IP-CIDR,192.0.2.64/26", "IP-CIDR,192.0.2.64/27",
                    "IP-CIDR,192.0.2.192/26", "IP-CIDR6,2001:db8::/33"]
        self.cfg["exclude"] = {"A": excluded, "B": excluded}
        self.cfg["custom_rules"] = {"A": ["IP-CIDR,192.0.2.96/28", "IP-CIDR6,2001:db8::1/128"]}
        self.cfg["options"] = {"exclude_subnets": ["A"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [
            "IP-CIDR,192.0.2.0/26,no-resolve", "IP-CIDR,192.0.2.128/26,no-resolve",
            "IP-CIDR6,2001:db8:8000::/33,no-resolve"])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], [
            "IP-CIDR,192.0.2.0/24,no-resolve", "IP-CIDR6,2001:db8::/32,no-resolve"])

    def test_subnet_exclusion_preserves_exact_and_source_local_filters(self):
        self.cfg["options"] = {"exclude_subnets": ["A"]}
        self.cfg["exclude"] = {"A": [self.rules[0], "IP-CIDR,192.0.2.0/25,no-resolve"]}
        self.cfg["sources"][0]["exclude"] = ["IP-CIDR,192.0.2.128/25"]
        self.source.write_text("\n".join(self.rules + ["IP-CIDR,192.0.2.0/24"]))
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules[1:] + ["IP-CIDR,192.0.2.0/24"])

    def test_invalid_subnet_settings_stop_publication(self):
        old = self.a.read_bytes()
        for labels, rule in [("A", "IP-CIDR,192.0.2.0/24"), (["typo"], "IP-CIDR,192.0.2.0/24"),
                             (["A"], "IP-CIDR,2001:db8::/32"), (["A"], "IP-CIDR,192.0.2.0/33")]:
            self.cfg["options"] = {"exclude_subnets": labels}
            self.cfg["exclude"] = {"A": [rule]}
            with self.subTest(labels=labels, rule=rule), self.assertRaises(ValueError):
                self.build()
            self.assertEqual(self.a.read_bytes(), old)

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
        self.cfg["options"] = {"max_drop_percent": 100, "deduplicate": False}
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

    def test_custom_rules_merge_by_label_and_respect_exclusion_scope(self):
        extra = "IP-CIDR,192.0.2.0/24,no-resolve"
        self.cfg["sources"][0]["exclude"] = [self.rules[0]]
        self.cfg["sources"].append({"label": "B", "path": "input.list"})
        self.cfg["custom_rules"] = {
            "A": [extra, self.rules[0], self.rules[1], "DOMAIN,ignore.example", extra],
            "B": [],
        }
        self.cfg["exclude"] = {"A": ["DOMAIN,ignore.example"]}
        self.cfg["options"] = {"sort": True}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], sorted(self.rules + [extra]))
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], self.rules)

    def test_custom_rules_keep_order_and_duplicates_when_requested(self):
        extra = ['URL-REGEX,"https://example.org/a{1,3}"', self.rules[0]]
        self.cfg["custom_rules"] = {"A": extra}
        self.cfg["options"] = {"deduplicate": False, "sort": False}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + extra)

    def test_invalid_custom_rules_preserve_published_output(self):
        before = self.a.read_bytes()
        invalid = [None, self.rules, {"typo": []}, {"A": "DOMAIN,example.org"},
                   {"A": [123]}, {"A": ["DOMAIN,"]}, {"A": ["BAD,example.org"]},
                   {"A": ["DOMAIN,a.example\nDOMAIN,b.example"]},
                   {"A": ["DOMAIN,example.org,DIRECT"]}]
        for value in invalid:
            with self.subTest(value=value):
                self.cfg["custom_rules"] = value
                with self.assertRaisesRegex(ValueError, "custom_rules"):
                    self.build()
                self.assertEqual(self.a.read_bytes(), before)

    def test_duplicate_yaml_keys_rejected_at_all_levels(self):
        before = self.a.read_bytes()
        path = self.root / "Config/rule-sources.yaml"
        for text in ("sources: []\nsources: []", "exclude:\n  A: []\n  A: []",
                     "sources:\n  - {label: A, path: a, path: b}"):
            path.write_text(text)
            with self.assertRaisesRegex(ValueError, r"YAML line .*duplicate key"):
                merger.main(self.root)
            self.assertEqual(self.a.read_bytes(), before)

    def test_invalid_yaml_settings_rejected_before_download(self):
        valid = {"label": "A", "url": "https://example.org/input.list"}
        for bad in [{"sorces": []}, {"options": {"sort": "false"}},
                    {"options": {"max_drop_percent": 101}}, {"options": {"dedup": True}},
                    {"sources": [valid, None]}, {"sources": [dict(valid, no_resovle=True)]},
                    {"sources": [dict(valid, trim_inline_comments=1)]},
                    {"sources": [dict(valid, url="ftp://example.org/list")]},
                    {"sources": [dict(valid, allow_types=[{}])]},
                    {"sources": [dict(valid, path="other.list")]},
                    {"sources": [valid, {"label": "A", "path": "../outside.list"}]},
                    {"exclude": {"A": ["IP-CIDR,192.0.2.0/99,no-resolve"]}},
                    {"sources": [valid, dict(valid, exclude=["IP-ASN,ASbad"])]}]:
            self.cfg = {"sources": [valid], **bad}
            with self.subTest(bad=bad), patch.object(merger, "fetch_url") as fetch:
                with self.assertRaises(ValueError):
                    self.build()
                fetch.assert_not_called()

    def test_malformed_rules_stop_publication_even_without_subnet_exclusions(self):
        before = self.a.read_bytes()
        for line in ["IP-CIDR,192.0.2.0/99", "IP-CIDR,192.0.2.1/24", "IP-CIDR,2001:db8::/32",
                     "IP-CIDR6,192.0.2.0/24", "IP-ASN,bad", "IP-ASN,AS4294967296", "IP-ASN,0",
                     "GEOIP,foo", "DOMAIN,host.example,DIRECT", "DOMAIN,a.example,pre-matching",
                     "DOMAIN,a.example,no-resolve", "DOMAIN-SUFFIX,foo..bar", "DEST-PORT,70000"]:
            with self.subTest(line=line):
                self.source.write_text("# first\nDOMAIN,ok.example\n" + line)
                with self.assertRaisesRegex(ValueError, r"A .*input.list.*line 3"):
                    self.build()
                self.source.write_text("\n".join(self.rules))
                self.cfg["custom_rules"] = {"A": [line]}
                with self.assertRaisesRegex(ValueError, r"custom_rules.A\[0\]"):
                    self.build()
                del self.cfg["custom_rules"]
                self.assertEqual(self.a.read_bytes(), before)

    def test_conf_checks_original_line_and_rejects_policy(self):
        with self.assertRaisesRegex(ValueError, "line 3"):
            parsed_lines("\n# note\nIP-ASN,64500,Proxy", {"path": "file.conf"}, True)
        rules = ["IP-CIDR,192.0.2.3", "IP-CIDR6,2001:db8::2", "IP-ASN,AS6949",
                 "GEOIP,unknown", "IP-ASN,UNKNOWN", "DEST-PORT,80-81", "SRC-PORT,>=50000"]
        self.assertEqual(parsed_lines("\n".join(rules), {"path": "file.conf"}, True), rules)

    def test_list_preserves_quoted_regex_and_removes_repeated_flags(self):
        regex = 'URL-REGEX,"https://host.example/a{1,3}  # x"'
        text = regex + " # note\nIP-ASN,AS6949,NO-RESOLVE,no-resolve // keep"
        src = {"trim_inline_comments": True, "no_resolve": True}
        self.assertEqual(parsed_lines(text, src, True), [regex, "IP-ASN,AS6949,NO-RESOLVE"])

    def test_default_allows_exactly_thirty_percent_and_preserves_failed_baseline(self):
        ten = [f"DOMAIN,{i}.example" for i in range(10)]
        self.source.write_text("\n".join(ten))
        self.build()
        self.source.write_text("\n".join(ten[:6]))
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, r"A \(input.list\): 10 -> 6.*exceeds 30%"):
                self.build()
        self.source.write_text("\n".join(ten[:7]))
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], ten[:7])
        self.source.write_text("\n".join(ten[:5]))
        self.build()  # 7 -> 5 is below 30%, even though 10 -> 5 would fail.

    def test_source_drop_stops_whole_batch_even_if_region_grows(self):
        self.cfg["options"] = {"max_drop_percent": 20}
        other = self.root / "other.list"
        other.write_text("\n".join(self.rules))
        self.cfg["sources"].extend([{"label": "B", "path": "input.list"},
                                    {"label": "B", "path": "other.list"}])
        self.build()
        before = self.snapshot()
        self.source.write_text("\n".join(self.rules + ["DOMAIN,new.example"]))
        self.cfg["custom_rules"] = {"B": ["DOMAIN,extra.example"]}
        other.write_text("\n".join(self.rules[:3]))
        with self.assertRaisesRegex(ValueError, r"B \(other.list\): 5 -> 3.*exceeds 20%"):
            self.build()
        self.assertEqual(self.snapshot(), before)

    def test_custom_deletions_and_exclusions_do_not_affect_source_counts(self):
        self.cfg["custom_rules"] = {"A": [f"DOMAIN,custom{i}.test" for i in range(50)]}
        self.build()
        baseline = self.out / merger.SOURCE_COUNTS
        self.assertEqual(json.loads(baseline.read_text()), {"A": {"input.list": {"format": "rule-set", "count": 5}}})
        self.cfg["custom_rules"] = {"A": []}
        self.cfg["sources"][0]["exclude"] = self.rules[:2]
        self.cfg["exclude"] = {"A": self.rules[2:4]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules[4:])
        self.assertEqual(json.loads(baseline.read_text()), {"A": {"input.list": {"format": "rule-set", "count": 5}}})

    def test_unchanged_output_still_records_new_counts(self):
        before = self.a.read_bytes()
        self.source.write_text("\n".join(self.rules * 2))
        self.build()
        self.assertEqual(self.a.read_bytes(), before)
        self.source.write_text("\n".join(self.rules))
        with self.assertRaisesRegex(ValueError, "10 -> 5"):
            self.build()

    def test_sources_added_removed_or_reordered_have_independent_history(self):
        other = self.root / "other.list"
        other.write_text("DOMAIN,new.test")
        self.cfg["sources"].insert(0, {"label": "A", "path": "other.list"})
        self.build()
        self.cfg["sources"].reverse()
        self.build()
        self.cfg["sources"].pop(0)
        self.build()
        self.assertEqual(json.loads((self.out / merger.SOURCE_COUNTS).read_text()),
                         {"A": {"other.list": {"format": "rule-set", "count": 1}}})

    @patch("Scripts.merge_rules.fetch_url")
    def test_same_url_has_separate_baselines_by_region_and_selection(self, fetch):
        url = "https://example.org/feeds.list"
        fetch.return_value = "\n".join(self.rules + ["GEOIP,HK", "GEOIP,JP"])
        self.cfg["sources"] = [{"label": "A", "url": url, "allow_types": ["DOMAIN"]},
                               {"label": "B", "url": url},
                               {"label": "B", "url": url, "allow_types": ["GEOIP"]}]
        self.build()
        self.cfg["sources"].reverse()
        fetch.return_value = "\n".join(self.rules + ["GEOIP,HK"])
        with self.assertRaisesRegex(ValueError, r"B .*feeds.list.*GEOIP.*2 -> 1"):
            self.build()
        counts = json.loads((self.out / merger.SOURCE_COUNTS).read_text())
        self.assertEqual([v["count"] for v in counts["A"].values()], [5])
        self.assertEqual(sorted(v["count"] for v in counts["B"].values()), [2, 7])

    def test_invalid_baseline_never_resets_protection_silently(self):
        baseline = self.out / merger.SOURCE_COUNTS
        for bad in ["{", "{}", '{"A": {"input.list": false}}', '{"A": {"input.list": -1}}']:
            baseline.write_text(bad)
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid source counts"):
                self.build()
            self.assertEqual(baseline.read_text(), bad)

    def test_all_excluded_still_blocks_empty_output_and_preserves_counts(self):
        before = self.snapshot()
        self.cfg["exclude"] = {"A": self.rules}
        self.source.write_text("\n".join(self.rules * 2))
        with self.assertRaisesRegex(ValueError, "empty subscription"):
            self.build()
        self.assertEqual(self.snapshot(), before)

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

    def test_remote_txt_converts_cidrs(self):
        src = {"url": "https://example.org/CN.TXT?raw=1#latest"}
        text = ("\ufeff# routes\r\n; comment\r\n// comment\r\n\r\n"
                "  1.0.1.0/24  # network\r\n2001:0db8::/32 ; ipv6\n1.2.3.4/32")
        self.assertEqual(parsed_lines(text, src, True), [
            "IP-CIDR,1.0.1.0/24", "IP-CIDR6,2001:db8::/32", "IP-CIDR,1.2.3.4/32"])
        src["allow_types"] = ["IP-CIDR6"]
        self.assertEqual(parsed_lines(text, src, True), ["IP-CIDR6,2001:db8::/32"])

    def test_txt_no_resolve_is_opt_in_for_both_ip_versions(self):
        text = "1.0.1.0/24 # IPv4\n2001:db8::/32"
        plain = ["IP-CIDR,1.0.1.0/24", "IP-CIDR6,2001:db8::/32"]
        for src in ({"url": "https://example.org/ranges.txt?v=1"}, {"format": "rule-set"}):
            with self.subTest(src=src):
                self.assertEqual(parsed_lines(text, src, True), plain)
                self.assertEqual(parsed_lines(text, dict(src, no_resolve=False), True), plain)
                self.assertEqual(parsed_lines(text, dict(src, no_resolve=True), True),
                                 [rule + ",no-resolve" for rule in plain])

    def test_no_resolve_requires_boolean(self):
        for fmt in ("auto", "rule-set", "domain-set"):
            for value in ("false", "true", 0, 1, None):
                with self.subTest(fmt=fmt, value=value), self.assertRaisesRegex(ValueError, "no_resolve"):
                    parsed_lines("1.0.1.0/24", {"format": fmt, "no_resolve": value}, True)

    def test_no_resolve_for_ip_rules_in_lists_and_confs(self):
        ip_rules = ["IP-CIDR,192.0.2.0/24", "IP-CIDR6,2001:db8::/32", "IP-ASN,12345", "GEOIP,CN"]
        unchanged = ["IP-CIDR,198.51.100.0/24,no-resolve",
                     "IP-CIDR6,2001:db8:1::/48,no-resolve,extended-matching",
                     "DOMAIN,example.org", "SRC-IP,192.0.2.0/24"]
        text = "\n".join(ip_rules + unchanged)
        for path in ("rules.list", "rules.conf"):
            with self.subTest(path=path):
                src = {"path": path}
                disabled = dict(src, no_resolve=False)
                unmarked = ip_rules + ["IP-CIDR,198.51.100.0/24",
                                       "IP-CIDR6,2001:db8:1::/48,extended-matching"] + unchanged[2:]
                self.assertEqual(parsed_lines(text, disabled, True), unmarked)
                self.assertEqual(parsed_lines(text, src, True), unmarked)
                enabled = dict(src, no_resolve=True)
                result = parsed_lines(text, enabled, True)
                self.assertEqual(result, [r + ",no-resolve" for r in ip_rules] + unchanged)
                self.assertEqual(parsed_lines("\n".join(result), enabled, True), result)
                self.assertEqual(parsed_lines("\n".join(result), disabled, True), unmarked)

    def test_false_removes_only_no_resolve_flags_and_keeps_comments(self):
        src = {"path": "a.list", "no_resolve": False}
        text = ("IP-CIDR,192.0.2.0/24, NO-RESOLVE ,extended-matching,no-resolve # no-resolve\n"
                "IP-CIDR6,2001:db8::/32,no-resolve // kept\n"
                "IP-ASN,12345,no-resolve\nGEOIP,CN,no-resolve\nDOMAIN,no-resolve.example")
        expected = ["IP-CIDR,192.0.2.0/24,extended-matching # no-resolve",
                    "IP-CIDR6,2001:db8::/32 // kept",
                    "IP-ASN,12345", "GEOIP,CN", "DOMAIN,no-resolve.example"]
        self.assertEqual(parsed_lines(text, src, True), expected)
        self.assertEqual(parsed_lines("\n".join(expected), src, True), expected)

    def test_geoip_and_asn_flags_preserve_comments_and_other_parameters(self):
        text = "GEOIP,HK, NO-RESOLVE ,extended-matching # keep\nIP-ASN,64500 // no-resolve"
        enabled = {"path": "input.list", "no_resolve": True}
        marked = parsed_lines(text, enabled, True)
        self.assertEqual(marked, ["GEOIP,HK, NO-RESOLVE ,extended-matching # keep",
                                  "IP-ASN,64500,no-resolve // no-resolve"])
        self.assertEqual(parsed_lines("\n".join(marked), {"path": "input.list"}, True),
                         ["GEOIP,HK,extended-matching # keep", "IP-ASN,64500 // no-resolve"])

    def test_geoip_and_asn_source_flags_before_exclusions_and_dedup(self):
        (self.root / "profile.conf").write_text(
            "GEOIP,CN,no-resolve\nIP-ASN,64500\n"
            "IP-ASN,64500,no-resolve\n")
        src = {"path": "profile.conf"}
        self.cfg["sources"].extend([
            dict(src, label="A", no_resolve=False, exclude=["IP-ASN,64500"]),
            dict(src, label="B", no_resolve=True),
        ])
        self.cfg["custom_rules"] = {"A": ["IP-ASN,64501,no-resolve"], "B": ["GEOIP,HK"]}
        self.cfg["exclude"] = {"B": ["GEOIP,CN,no-resolve"]}
        self.cfg["options"] = {"exclude_subnets": ["A", "B"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:],
                         self.rules + ["GEOIP,CN", "IP-ASN,64501,no-resolve"])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:],
                         ["IP-ASN,64500,no-resolve", "GEOIP,HK"])

    def test_false_applies_before_exclusions_and_regional_dedup(self):
        plain = "IP-CIDR,192.0.2.0/24"
        marked = plain + ",no-resolve"
        (self.root / "cn.conf").write_text(
            "IP-CIDR,192.0.2.0/24,no-resolve\n"
            "IP-CIDR6,2001:db8::/32,no-resolve\n")
        (self.root / "cn.list").write_text(marked + "\n" + plain)
        self.cfg["sources"].extend([
            {"label": "A", "path": "cn.conf", "no_resolve": False,
             "exclude": ["IP-CIDR6,2001:db8::/32"]},
            {"label": "A", "path": "cn.list", "no_resolve": False},
            {"label": "B", "path": "cn.list", "no_resolve": True},
        ])
        custom = "IP-CIDR,198.51.100.0/24,no-resolve"
        self.cfg["custom_rules"] = {"A": [custom]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [plain, custom])
        self.assertEqual((self.out / "B.list").read_text().splitlines()[4:], [marked])
        self.cfg["sources"].append({"label": "A", "path": "cn.list", "no_resolve": True})
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [marked, custom])

    def test_list_no_resolve_respects_comments_case_and_other_flags(self):
        src = {"url": "https://example.org/a.list", "no_resolve": True}
        text = ("IP-CIDR,192.0.2.0/24 # no-resolve\n"
                "IP-CIDR6,2001:db8::/32, NO-RESOLVE ,extended-matching // keep\n"
                "IP-CIDR,198.51.100.0/24,extended-matching")
        self.assertEqual(parsed_lines(text, src, True), [
            "IP-CIDR,192.0.2.0/24,no-resolve # no-resolve",
            "IP-CIDR6,2001:db8::/32, NO-RESOLVE ,extended-matching // keep",
            "IP-CIDR,198.51.100.0/24,extended-matching,no-resolve"])

    def test_conf_no_resolve_before_exclusions(self):
        (self.root / "profile.conf").write_text(
            "IP-CIDR,192.0.2.0/24\nIP-CIDR6,2001:db8::/32,NO-RESOLVE\n"
            "IP-CIDR,203.0.113.0/24\n")
        (self.root / "extra.list").write_text(
            "IP-CIDR,203.0.113.0/24,no-resolve\nIP-CIDR,192.0.2.0/24\n")
        self.cfg["sources"].extend([
            {"label": "A", "path": "profile.conf",
             "no_resolve": True, "exclude": ["IP-CIDR,192.0.2.0/24,no-resolve"]},
            {"label": "A", "path": "extra.list"},
        ])
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [
            "IP-CIDR6,2001:db8::/32,NO-RESOLVE", "IP-CIDR,203.0.113.0/24,no-resolve",
            "IP-CIDR,192.0.2.0/24"])

    def test_txt_no_resolve_is_per_source_and_precedes_exclusion_and_dedup(self):
        (self.root / "both.txt").write_text("1.0.1.0/24\n2001:db8::/32\n1.0.2.0/23")
        self.cfg["sources"].extend([
            {"label": "A", "path": "both.txt", "no_resolve": True,
             "exclude": ["IP-CIDR,1.0.2.0/23,no-resolve"]},
            {"label": "A", "path": "both.txt", "allow_types": ["IP-CIDR6"]},
        ])
        self.cfg["exclude"] = {"A": ["IP-CIDR6,2001:db8::/32,no-resolve"]}
        self.cfg["custom_rules"] = {"A": ["IP-CIDR,1.0.1.0/24,no-resolve"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [
            "IP-CIDR,1.0.1.0/24,no-resolve", "IP-CIDR6,2001:db8::/32"])

    def test_only_supported_output_formats_and_no_policies(self):
        for bad in [{"format": value} for value in ("list", "conf", "txt", "unknown", None)] + [
            {"policies": ["Proxy"]}, {"format": "domain-set", "no_resolve": "true"}
        ]:
            self.cfg["sources"] = [dict(label="A", url="https://example.org/file", **bad)]
            with self.subTest(bad=bad), patch.object(merger, "fetch_url") as fetch:
                with self.assertRaises(ValueError):
                    self.build()
                fetch.assert_not_called()

    @patch("Scripts.merge_rules.fetch_url")
    def test_txt_merges_with_list_and_conf_and_respects_exclusions(self, fetch):
        (self.root / "cn.txt").write_text("1.0.1.0/24\n1.0.2.0/23\n1.2.4.0/24\n")
        (self.root / "cn.conf").write_text("IP-CIDR,1.0.1.0/24\n")
        fetch.return_value = "# aggregated routes\n1.2.4.0/24\n1.8.1.0/24\n1.8.8.0/24"
        self.cfg["sources"].extend([
            {"label": "A", "path": "cn.txt", "exclude": ["IP-CIDR,1.2.4.0/24"]},
            {"label": "A", "path": "cn.conf"},
            {"label": "A", "url": "https://example.org/chnroutes.txt"},
        ])
        self.cfg["exclude"] = {"A": ["IP-CIDR,1.8.1.0/24"]}
        self.cfg["custom_rules"] = {"A": ["IP-CIDR,1.8.8.0/24"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules + [
            "IP-CIDR,1.0.1.0/24", "IP-CIDR,1.0.2.0/23", "IP-CIDR,1.2.4.0/24", "IP-CIDR,1.8.8.0/24"])

    def test_bad_txt_rejects_entire_source_and_keeps_previous_file(self):
        before = self.a.read_bytes()
        self.cfg["sources"].append({"label": "A", "path": "bad.txt"})
        for bad in ("192.0.2.1", "192.0.2.1/24", "192.0.2.0/33", "2001:db8::/129",
                    "999.1.1.0/24", "<html>error</html>", "example..com"):
            with self.subTest(bad=bad):
                (self.root / "bad.txt").write_text("1.0.1.0/24\n# rows\n" + bad)
                with self.assertRaisesRegex(ValueError, r"bad\.txt.*line 3:"):
                    self.build()
                self.assertEqual(self.a.read_bytes(), before)
        with self.assertRaisesRegex(ValueError, "no usable rules"):
            parsed_lines("# empty\n", {"format": "auto"}, True)

    def test_ipv6_and_comments(self):
        rule = "IP-CIDR6,2001:db8::/32,no-resolve"
        src = {"allow_types": ["IP-CIDR6"], "trim_inline_comments": True, "no_resolve": True}
        text = "\ufeff# header\nDOMAIN,x\n" + rule + " # comment"
        self.assertEqual(parsed_lines(text, src, True), [rule])

    def test_profiles_and_policy_names_rejected_regardless_of_extension(self):
        for path in ("rules.list", "rules.txt", "rules.conf", "rules"):
            for text in ("[Rule]\nDOMAIN,x.example", "[General]\nkey=value",
                         "DOMAIN,host.example,Proxy", "FINAL,DIRECT"):
                with self.subTest(path=path, text=text), self.assertRaises(ValueError):
                    parsed_lines(text, {"path": path}, True)

    @patch("Scripts.merge_rules.fetch_url")
    def test_mix_remote_conf_and_local_list(self, fetch):
        fetch.return_value = (
            "DOMAIN,0.example\r\nDOMAIN,skip.example\r\n"
            "IP-CIDR,192.0.2.0/24,no-resolve // comment\r\n"
            "DOMAIN-SUFFIX,other.example\r\n"
        )
        self.cfg["sources"].append({
            "label": "A", "url": "https://example.org/feed.CONF?v=1#latest",
            "exclude": ["DOMAIN,skip.example"], "trim_inline_comments": True,
        })
        self.cfg["exclude"] = {"A": ["DOMAIN-SUFFIX,other.example"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:],
                         self.rules + ["IP-CIDR,192.0.2.0/24"])

    def test_local_domain_set_conf(self):
        (self.root / "hosts.conf").write_text("a.example # exact\n.b.example\n; note\n")
        self.cfg["sources"].append({"label": "A", "path": "hosts.conf"})
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules)
        self.assertEqual(self.domains.read_text().splitlines()[4:], ["a.example", ".b.example"])

    def test_unified_rules_and_quoted_values(self):
        regex = r'URL-REGEX,"https://host\.example/a{1,3} # x"'
        text = (regex + ' // comment\n'
                'PROCESS-NAME,/Applications/My App.app/,include-children\n'
                'DOMAIN,ignore.example')
        src = {"format": "rule-set", "trim_inline_comments": True,
               "allow_types": ["URL-REGEX", "PROCESS-NAME"]}
        self.assertEqual(parsed_lines(text, src, True), [
            regex, "PROCESS-NAME,/Applications/My App.app/,include-children",
        ])

    def test_auto_uses_all_input_before_filtering_and_ignores_extension(self):
        bare = "\ufeff# comment\n A.Example. // note\n.b.example\n; ignored\n"
        for path in ("rules", "rules.list", "rules.txt", "rules.conf", "rules.yaml"):
            with self.subTest(path=path):
                src = {"path": path, "no_resolve": True}
                self.assertEqual(merger.source_rules(bare, src, True),
                                 ("domain-set", ["a.example", ".b.example"]))
                typed = ["DOMAIN,x.example", "DOMAIN-SUFFIX,y.example"]
                self.assertEqual(merger.source_rules("\n".join(typed), src, True), ("rule-set", typed))
                mixed = bare + "192.0.2.0/24\n2001:db8::/32\nDOMAIN,z.example"
                expected = ["DOMAIN,A.Example.", "DOMAIN-SUFFIX,b.example",
                            "IP-CIDR,192.0.2.0/24,no-resolve", "IP-CIDR6,2001:db8::/32,no-resolve",
                            "DOMAIN,z.example"]
                self.assertEqual(merger.source_rules(mixed, src, True), ("rule-set", expected))
                src["allow_types"] = ["DOMAIN-SUFFIX"]
                self.assertEqual(merger.source_rules(mixed, src, True), ("rule-set", [expected[1]]))

    def test_explicit_conversions_and_lossless_filtering(self):
        text = "a.example\n.b.example"
        self.assertEqual(merger.source_rules(text, {"format": "rule-set"}, True),
                         ("rule-set", ["DOMAIN,a.example", "DOMAIN-SUFFIX,b.example"]))
        src = {"format": "domain-set", "no_resolve": True}
        typed = "DOMAIN,A.example # note\nDOMAIN-SUFFIX,B.example."
        self.assertEqual(merger.source_rules(typed, src, True), ("domain-set", text.splitlines()))
        for bad in ("IP-ASN,123", "192.0.2.0/24", "DOMAIN-KEYWORD,abc", "DOMAIN-WILDCARD,*.example",
                    "DOMAIN,a.example,extended-matching", "USER-AGENT,abc"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "line 3.*domain-set"):
                merger.source_rules(typed + "\n" + bad, src, True)
        src["allow_types"] = ["DOMAIN", "DOMAIN-SUFFIX"]
        self.assertEqual(merger.source_rules(typed + "\nGEOIP,HK", src, True),
                         ("domain-set", text.splitlines()))
        with self.assertRaisesRegex(ValueError, "no usable"):
            merger.source_rules("GEOIP,HK", src, True)
        with self.assertRaisesRegex(ValueError, "invalid"):
            merger.source_rules(typed + "\nGEOIP,XXX", src, True)

    def setup_ads(self, entries):
        (self.root / "ads.list").write_text("\n".join(entries))
        self.cfg["sources"].append({"label": "Ads", "path": "ads.list"})
        self.ads = self.out / "Domain_Set/Ads.list"
        self.exceptions = self.out / "Domain_Set/Ads_Exclude.list"
        self.exception_badge = self.out / "badges/Ads_Exclude.svg"

    @staticmethod
    def domain_lines(path):
        return [line for line in path.read_text().splitlines() if line and not line.startswith("#")]

    def auto_report(self):
        return json.loads((self.out / "Ads_Auto_Exclude.json").read_text())

    def test_ads_auto_removes_only_equal_entries_before_ads_dedup(self):
        self.setup_ads([".EXAMPLE.org", ".ads.example.org", "api.example.org",
                        "0.example", ".1.example", "site.net", ".example.net", "other.test"])
        self.cfg["sources"].reverse()  # Ads may be listed before the regional feeds.
        self.cfg["custom_rules"] = {"A": ["DOMAIN-SUFFIX,Example.Org. # note",
                                           "DOMAIN-SUFFIX,site.net", "DOMAIN,api.example.net"]}
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".ads.example.org", "api.example.org",
                         ".1.example", "site.net", ".example.net", "other.test"])
        self.assertEqual(self.auto_report(), {"count": 2, "rules": [
            {"domain": ".example.org", "regions": ["A"], "matched_rule": "DOMAIN-SUFFIX,example.org"},
            {"domain": "0.example", "regions": ["A"], "matched_rule": "DOMAIN,0.example"}],
            "exception_count": 1, "exceptions": [
            {"domain": "api.example.net", "regions": ["A"], "matched_rule": "DOMAIN,api.example.net",
             "ads_suffix": ".example.net"}]})
        self.assertEqual(self.domain_lines(self.exceptions), ["api.example.net"])
        self.assertIn("广告自动排除 2", (self.out / "badges/Ads_Auto_Exclude.svg").read_text())
        self.assertIn("DOMAIN-SUFFIX,Example.Org.", self.a.read_text())
        counts = json.loads((self.out / merger.SOURCE_COUNTS).read_text())
        self.assertEqual(counts["Ads"]["ads.list"]["count"], 8)

    def test_ads_auto_matches_regional_domain_sets_and_counts_once_per_key(self):
        self.setup_ads(["0.example", "0.example", ".cdn.test", "keep.test"])
        (self.root / "more.conf").write_text("0.example\n.cdn.test\n")
        self.cfg["sources"].append({"label": "B", "path": "more.conf"})
        self.cfg["custom_rules"] = {"A": ["0.example"], "Ads": ["DOMAIN,0.example", "DOMAIN,extra.test"]}
        self.cfg["options"] = {"ads_auto_exclude": ["B", "A", "B"], "deduplicate": False}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), ["keep.test"])
        self.assertEqual(self.domain_lines(self.out / "Ads.list"), ["DOMAIN,extra.test"])
        self.assertEqual(self.auto_report(), {"count": 2, "rules": [
            {"domain": ".cdn.test", "regions": ["B"], "matched_rule": "DOMAIN-SUFFIX,cdn.test"},
            {"domain": "0.example", "regions": ["A", "B"], "matched_rule": "DOMAIN,0.example"}],
            "exception_count": 0, "exceptions": []})
        self.assertEqual(self.domain_lines(self.out / "Domain_Set/B.list"), ["0.example", ".cdn.test"])
        self.cfg["options"]["ads_auto_exclude"] = ["A"]
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".cdn.test", "keep.test"])
        self.assertEqual(self.auto_report()["rules"][0]["regions"], ["A"])

    def test_ads_auto_ignores_flags_patterns_and_removed_regional_rules(self):
        entries = ["api.test", ".img.test", "abc.example", ".child.foo.test",
                   "0.example", "1.example", "2.example"]
        self.setup_ads(entries)
        self.cfg["custom_rules"] = {
            "A": ["DOMAIN,api.test,extended-matching", "DOMAIN-SUFFIX,img.test,extended-matching",
                  "DOMAIN-KEYWORD,abc", "DOMAIN-WILDCARD,abc.example",
                  "DOMAIN-SUFFIX,foo.test", "DOMAIN-SUFFIX,child.foo.test"],
            "Ads": ["DOMAIN,2.example,extended-matching", "DOMAIN-KEYWORD,abc",
                    "DOMAIN-WILDCARD,1.example", "IP-ASN,64500"],
        }
        self.cfg["sources"][0]["exclude"] = ["DOMAIN,0.example"]
        self.cfg["exclude"] = {"A": ["DOMAIN,1.example"]}
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), entries[:-1])
        self.assertEqual(self.domain_lines(self.out / "Ads.list"), self.cfg["custom_rules"]["Ads"])
        self.assertEqual([r["domain"] for r in self.auto_report()["rules"]], ["2.example"])

    def test_ads_auto_manual_priority_recovery_and_disable(self):
        self.setup_ads([".root.test", "a.root.test", "3.example", "keep.example"])
        self.cfg["custom_rules"] = {"A": ["DOMAIN-SUFFIX,root.test"], "Ads": ["2.example"]}
        self.cfg["exclude"] = {"Ads": [".root.test"]}
        self.build()
        self.assertIn("3.example", self.domain_lines(self.ads))
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), [".root.test"])
        self.assertEqual([r["domain"] for r in self.auto_report()["rules"]], ["2.example", "3.example"])
        self.cfg["exclude"]["A"] = ["DOMAIN,3.example"]
        self.build()
        self.assertIn("3.example", self.domain_lines(self.ads))
        self.assertEqual(self.auto_report()["count"], 1)
        self.cfg["options"]["ads_auto_exclude"] = []
        self.build()
        self.assertIn("2.example", self.domain_lines(self.ads))
        self.assertEqual(self.auto_report(), {"count": 0, "rules": [], "exception_count": 0, "exceptions": []})
        self.assertIn("广告自动排除 0", (self.out / "badges/Ads_Auto_Exclude.svg").read_text())
        self.assertEqual(self.domain_lines(self.exceptions), [".root.test"])

    def test_ads_auto_child_scope_and_cross_region_dedup(self):
        self.setup_ads([".tracker.test", "exact.test", ".ads.site.test"])
        (self.root / "more.conf").write_text("api.tracker.test\n.pay.tracker.test\n")
        self.cfg["sources"].append({"label": "B", "path": "more.conf"})
        self.cfg["custom_rules"] = {"A": [
            "DOMAIN,API.Tracker.Test.", "DOMAIN-SUFFIX,pay.tracker.test", "DOMAIN,img.pay.tracker.test",
            "DOMAIN,tracker.test", "DOMAIN,badtracker.test", "DOMAIN,a.exact.test",
            "DOMAIN-SUFFIX,site.test", "DOMAIN,x.tracker.test,extended-matching",
            "DOMAIN-KEYWORD,adword", "DOMAIN-WILDCARD,*.banner.tracker.test"]}
        self.cfg["options"] = {"ads_auto_exclude": ["B", "A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".tracker.test", "exact.test", ".ads.site.test"])
        self.assertEqual(self.domain_lines(self.exceptions), [".pay.tracker.test", "api.tracker.test"])
        report = self.auto_report()
        self.assertEqual((report["count"], report["exception_count"]), (0, 2))
        for entry in report["exceptions"]:
            self.assertEqual(entry["regions"], ["A", "B"])
            self.assertEqual(entry["ads_suffix"], ".tracker.test")
        self.assertIn("广告例外 2", self.exception_badge.read_text())

    def test_ads_auto_only_surviving_parents_generate_exceptions(self):
        self.setup_ads([".gone.test", ".keep.test", ".child.keep.test", "other.test"])
        self.cfg["custom_rules"] = {"A": ["DOMAIN-SUFFIX,gone.test", "DOMAIN-SUFFIX,child.keep.test",
                                           "DOMAIN,deleted.keep.test", "DOMAIN,hidden.keep.test",
                                           "DOMAIN-KEYWORD,hidden", "api.gone.test"]}
        self.cfg["exclude"] = {"A": ["DOMAIN,deleted.keep.test"]}
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".keep.test", "other.test"])
        self.assertEqual(self.auto_report()["count"], 2)
        self.assertEqual(self.domain_lines(self.exceptions), [".child.keep.test"])
        self.assertEqual(self.auto_report()["exceptions"][0]["ads_suffix"], ".keep.test")

    def test_ads_auto_child_manual_priority_and_refresh(self):
        self.setup_ads([".root.test"])
        self.cfg["custom_rules"] = {"A": ["DOMAIN,x.pay.root.test", "DOMAIN,api.root.test",
                                           "DOMAIN,login.root.test"]}
        self.cfg["exclude"] = {"Ads": [".pay.root.test", "api.root.test"]}
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), [".pay.root.test", "api.root.test", "login.root.test"])
        self.assertEqual([r["domain"] for r in self.auto_report()["exceptions"]], ["login.root.test"])
        self.cfg["custom_rules"]["A"].pop()
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), [".pay.root.test", "api.root.test"])
        self.assertEqual(self.auto_report()["exceptions"], [])
        self.cfg["exclude"]["Ads"] = []
        self.build()
        self.assertEqual(self.auto_report()["exception_count"], 2)
        self.cfg["options"]["ads_auto_exclude"] = []
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), ["empty-ads-exclude.invalid"])
        self.assertEqual(self.auto_report()["exception_count"], 0)

    def test_ads_auto_bad_options_fail_before_download(self):
        self.setup_ads([".foo.example"])
        self.cfg["sources"].append({"label": "B", "url": "https://example.org/feed"})
        for bad in ("A", ["Ads"], ["missing"], [None], True, None):
            self.cfg["options"] = {"ads_auto_exclude": bad}
            with self.subTest(bad=bad), patch.object(merger, "fetch_url") as fetch:
                with self.assertRaisesRegex(ValueError, "ads_auto_exclude"):
                    self.build()
                fetch.assert_not_called()

    def test_ads_auto_empty_subscription_preserves_report_and_previous_outputs(self):
        self.setup_ads(["0.example", "new.test"])
        self.cfg["options"] = {"ads_auto_exclude": ["A"]}
        self.build()
        before = self.snapshot()
        self.cfg["custom_rules"] = {"A": ["DOMAIN,new.test"]}
        with self.assertRaisesRegex(ValueError, "Ads domain-set: empty subscription"):
            self.build()
        self.assertEqual(before, self.snapshot())

    def test_ads_exception_matching_and_independent_source_counts(self):
        self.setup_ads([".example.com", "api.example.com", ".pay.example.com", ".tracker.net",
                        "removed.test", ".otherexample.org"])
        self.cfg["custom_rules"] = {"Ads": [".custom.test", "removed.test"]}
        self.cfg["exclude"] = {"Ads": ["API.Example.Com.", ".pay.example.com", "x.pay.example.com",
                                       ".PAY.EXAMPLE.COM", "removed.test", ".example.org", "unused.test",
                                       "img.custom.test", "DOMAIN,foo.example.com", "IP-ASN,64500"]}
        self.build()
        ads = self.domain_lines(self.ads)
        exceptions = self.domain_lines(self.exceptions)
        self.assertEqual(exceptions, [".pay.example.com", "api.example.com", "img.custom.test"])
        self.assertNotIn("removed.test", ads)
        self.assertIn(".example.com", ads)
        self.assertIn("广告例外 3", self.exception_badge.read_text())
        counts = json.loads((self.out / merger.SOURCE_COUNTS).read_text())
        self.assertEqual(counts["Ads"]["ads.list"]["count"], 6)
        self.assertNotIn("Ads_Exclude", counts)

        def matches(host, entries):
            return any(host == item.lstrip(".") or (item.startswith(".") and host.endswith(item))
                       for item in entries)

        for host in ("api.example.com", "pay.example.com", "a.pay.example.com", "img.custom.test"):
            self.assertTrue(matches(host, ads) and matches(host, exceptions), host)
        for host in ("example.com", "a.api.example.com", "other.example.com", "notpay.example.com",
                     "tracker.net", "otherexample.org", "cdn.custom.test"):
            self.assertTrue(matches(host, ads) and not matches(host, exceptions), host)

    def test_ads_exception_apex_and_nested_survivors(self):
        self.setup_ads([".a.example", ".b.example", "cdn.b.example", "c.example", "d.example"])
        self.cfg["exclude"] = {"Ads": ["a.example", ".b.example", ".c.example", "d.example"]}
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), [".b.example", ".c.example", "a.example"])
        self.assertEqual(self.domain_lines(self.ads), [".a.example", "cdn.b.example", "c.example"])

    def test_ads_source_exclusions_are_not_global_and_other_labels_are_unchanged(self):
        self.setup_ads([".example.com", "api.example.com"])
        self.cfg["sources"][-1]["exclude"] = ["api.example.com"]
        self.cfg["sources"].append({"label": "Japan", "path": "ads.list"})
        self.cfg["exclude"] = {"Japan": ["api.example.com"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".example.com"])
        self.assertEqual(self.domain_lines(self.out / "Domain_Set/Japan.list"), [".example.com"])
        self.assertFalse((self.out / "Domain_Set/Japan_Exclude.list").exists())
        self.assertIn("# count: 0", self.exceptions.read_text())

    def test_ads_empty_exception_set_stays_loadable_and_clears_old_entries(self):
        self.setup_ads([".example.com", "empty-ads-exclude.invalid"])
        self.cfg["options"] = {"delete_orphan_outputs": True}
        self.build()
        placeholder = self.domain_lines(self.exceptions)
        self.assertEqual(len(placeholder), 1)
        self.assertTrue(placeholder[0].endswith(".invalid"))
        self.assertNotIn(placeholder[0], self.domain_lines(self.ads))
        self.assertIn("广告例外 0", self.exception_badge.read_text())
        self.assertEqual(self.statistics()["Ads_Exclude"]["total"], 0)
        before = self.exceptions.read_bytes()
        self.cfg["exclude"] = {"Ads": ["unrelated.example"]}
        self.build()
        self.assertEqual(self.exceptions.read_bytes(), before)
        self.cfg["exclude"]["Ads"] = ["api.example.com"]
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), ["api.example.com"])
        self.cfg["exclude"]["Ads"] = []
        self.build()
        self.assertEqual(self.domain_lines(self.exceptions), placeholder)
        self.assertIn("# count: 0", self.exceptions.read_text())
        self.assertIn("广告例外 0", self.exception_badge.read_text())
        self.cfg["sources"].pop()
        self.cfg.pop("exclude")
        self.build()
        self.assertFalse(self.exceptions.exists())
        self.assertFalse(self.exception_badge.exists())

    def test_ads_failures_preserve_both_lists(self):
        self.setup_ads([".example.com", "ads.test"])
        self.cfg["exclude"] = {"Ads": ["api.example.com"]}
        self.build()
        before = self.snapshot()
        self.cfg["exclude"]["Ads"] = [".example.com", "ads.test"]
        with self.assertRaisesRegex(ValueError, "empty subscription"):
            self.build()
        self.cfg["exclude"]["Ads"] = []
        (self.root / "ads.list").write_text("ads.test")
        with self.assertRaisesRegex(ValueError, "2 -> 1"):
            self.build()
        self.cfg["sources"].append({"label": "Ads_Exclude", "path": "ads.list"})
        with self.assertRaisesRegex(ValueError, "Ads_Exclude"):
            self.build()
        self.assertEqual(before, self.snapshot())

    def test_single_label_suffix_in_ads_feed(self):
        self.setup_ads([".DATA", "api.data", "example.data", "data.example"])
        self.cfg["exclude"] = {"Ads": ["api.data"]}
        self.build()
        self.assertEqual(self.domain_lines(self.ads), [".data", "data.example"])
        self.assertEqual(self.domain_lines(self.exceptions), ["api.data"])
        for invalid in ("data", "error", "..data", ".123", ".bad-", "192.0.2.1"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                merger.source_rules(invalid, {"format": "auto"}, True)

    def test_domain_dedup_respects_labels_and_input_order(self):
        entries = ["x.foo.example", "notfoo.example", "foo.example", ".bar.foo.example",
                   "api.bar.foo.example", ".foo.example", ".foo.example", "a.example", "b.a.example"]
        keep = ["notfoo.example", ".foo.example", "a.example", "b.a.example"]
        self.assertEqual(merger.deduplicate_domains(entries), keep)
        self.assertEqual(merger.deduplicate_domains(reversed(entries)), keep[::-1])

    def test_dual_outputs_are_independent_by_region_and_type(self):
        (self.root / "domains.txt").write_text("0.example\n.ROOT.example\nx.root.example\nskip.example")
        (self.root / "more.list").write_text("X.ROOT.EXAMPLE\n.api.root.example\n")
        self.cfg["sources"].extend([
            {"label": "A", "path": "domains.txt", "exclude": ["skip.example"]},
            {"label": "A", "path": "more.list"},
            {"label": "B", "path": "domains.txt"},
        ])
        self.cfg["exclude"] = {"A": [".Root.Example", "remove.example", "DOMAIN,other.example"]}
        self.cfg["custom_rules"] = {"A": ["0.example", "other.example", "remove.example",
                                         "DOMAIN,remove.example", "DOMAIN,other.example", "DOMAIN,skip.example"]}
        self.cfg["options"] = {"sort": True, "exclude_subnets": ["A", "B"]}
        self.build()
        self.assertEqual(self.a.read_text().splitlines()[4:],
                         self.rules + ["DOMAIN,remove.example", "DOMAIN,skip.example"])
        self.assertEqual(self.domains.read_text().splitlines()[4:],
                         [".api.root.example", "0.example", "other.example", "x.root.example"])
        self.assertEqual((self.out / "Domain_Set/B.list").read_text().splitlines()[4:],
                         [".root.example", "0.example", "skip.example"])
        self.assertFalse((self.out / "B.list").exists())
        self.cfg["options"] = {"deduplicate": False}
        self.build()
        self.assertEqual(self.domains.read_text().splitlines()[4:].count("x.root.example"), 2)

    def test_old_baseline_migrates_without_bypassing_drop_guard(self):
        path = self.out / merger.SOURCE_COUNTS
        old = json.dumps({"A": {"input.list": 10}})
        path.write_text(old)
        with self.assertRaisesRegex(ValueError, "10 -> 5"):
            self.build()
        self.assertEqual(path.read_text(), old)
        self.source.write_text("\n".join(self.rules * 2))
        self.build()
        self.assertEqual(json.loads(path.read_text())["A"]["input.list"], {"count": 10, "format": "rule-set"})

    def test_format_change_requires_explicit_override_in_both_directions(self):
        self.source.write_text("\n".join(r.split(",")[1] for r in self.rules))
        with self.assertRaisesRegex(ValueError, "rule-set -> domain-set"):
            self.build()
        self.assertFalse(self.domains.exists())
        self.cfg["sources"][0]["format"] = "domain-set"
        self.cfg["options"] = {"delete_orphan_outputs": True}
        self.build()
        self.assertFalse(self.a.exists())
        before = self.domains.read_bytes()
        self.cfg["sources"][0]["format"] = "auto"
        self.source.write_text("\n".join(self.rules))
        with self.assertRaisesRegex(ValueError, "domain-set -> rule-set"):
            self.build()
        self.assertEqual(self.domains.read_bytes(), before)
        self.cfg["sources"][0]["format"] = "rule-set"
        self.build()
        self.assertTrue(self.a.exists())
        self.assertFalse(self.domains.exists())

    def test_domain_failure_prevents_all_writes_including_badges_and_counts(self):
        hosts = self.root / "domains"
        hosts.write_text("\n".join(f"{i}.example" for i in range(5)))
        self.cfg["sources"].append({"label": "Japan", "path": "domains"})
        self.build()
        self.assertFalse((self.out / "badges/Domain_Set_Japan.svg").exists())
        self.assertIn("日本 5", (self.out / "badges/Japan.svg").read_text())
        self.assertTrue((self.out / "badges/updated.svg").exists())

        before = self.snapshot()
        self.cfg["custom_rules"] = {"A": ["DOMAIN,new.example"]}
        hosts.write_text("1.example\n2.example\n3.example")
        with self.assertRaisesRegex(ValueError, "5 -> 3"):
            self.build()
        self.assertEqual(before, self.snapshot())
        hosts.write_text("\n".join(f"{i}.example" for i in range(5)))
        self.cfg["exclude"] = {"Japan": hosts.read_text().splitlines()}
        with self.assertRaisesRegex(ValueError, "empty subscription"):
            self.build()
        self.assertEqual(before, self.snapshot())

    def test_custom_domains_create_separate_output_and_use_orphan_option(self):
        self.cfg["custom_rules"] = {"A": ["Example.org", ".example.org", ".example.org"]}
        self.build()
        self.assertEqual(self.domains.read_text().splitlines()[4:], [".example.org"])
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules)
        self.cfg["custom_rules"] = {}
        self.build()
        self.assertTrue(self.domains.exists())
        self.cfg["options"] = {"delete_orphan_outputs": True}
        self.build()
        self.assertFalse(self.domains.exists())

    def test_same_feed_can_supply_both_subscriptions_in_either_order(self):
        self.cfg["sources"].append({"label": "A", "path": "input.list", "format": "domain-set"})
        self.build()
        self.assertEqual(self.domains.read_text().splitlines()[4:], [f"{i}.example" for i in range(5)])
        self.assertEqual(self.a.read_text().splitlines()[4:], self.rules)
        original = (self.out / merger.SOURCE_COUNTS).read_bytes()
        self.cfg["sources"].reverse()
        self.build()
        self.assertEqual((self.out / merger.SOURCE_COUNTS).read_bytes(), original)
        self.source.write_text("\n".join(self.rules[:3]))
        with self.assertRaisesRegex(ValueError, "5 -> 3"):
            self.build()

    def test_invalid_or_empty_conf_does_not_publish(self):
        old = self.a.read_bytes()
        self.cfg["sources"].append({"label": "A", "path": "bad.conf"})
        for text in ("[General]\nkey = value", "[Rule]\nFINAL,DIRECT", "<html>error</html>",
                     "DOMAIN,ok.example\nDOMAIN,,DIRECT", 'DOMAIN,"broken.example,Proxy'):
            with self.subTest(text=text):
                (self.root / "bad.conf").write_text(text)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertEqual(self.a.read_bytes(), old)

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
