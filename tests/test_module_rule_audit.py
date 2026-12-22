import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from audit_module_rules import audit_module, audit_modules, covered, inspect_pattern, main, targets


class ModuleRuleAuditTest(unittest.TestCase):
    def test_escaped_and_grouped_url_prefixes_keep_host_and_query_checks(self):
        for pattern in (
            r"(?i:^https\:\/\/a\.test\/jump\?next=)",
            r"(?i:(^https:\/\/a\.test\/jump\?next=)(http.*)(&id=.*))",
            r"^(?:https?://)a\.test/jump\?next=",
            r"^(https?)://a\.test/jump\?next=",
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(list(inspect_pattern(pattern, [])), [
                    ("mitm-uncovered", "a.test"), ("regex-first-query-key", "next")])
        self.assertEqual(list(inspect_pattern(r"(?i:(^https://a\.test/boot$))", ["a.test"])),
                         [("regex-path-end", "/boot")])
        self.assertEqual(list(inspect_pattern(r"(?i:^https://(a\.test|b\.test)$)", ["a.test"])),
                         [("mitm-uncovered", "b.test")])
        for dynamic in (r"(?i:^https:?\/\/a\.test\/boot$)", r"^(?:http|https)://a\.test/"):
            self.assertEqual(list(inspect_pattern(dynamic, []))[0][0], "mitm-unresolved")

    def test_coverage_in_all_url_sections_ignores_targets_and_payloads(self):
        module = r"""[Rule]
URL-REGEX,"^https?:\/\/(first|second)\.example\.org\/path",REJECT,extended-matching
AND,((DOMAIN,www.example.org),(URL-REGEX,^https://nested\.example\.org/path,extended-matching)),DIRECT
[URL Rewrite]
^https://a\.test/ https://other.test/ 302
[Map Local]
(?i:^https:\/\/b\.test\/) data-type=text data="https://other.test"
[Header Rewrite]
http-request ^https://c\.test/ header-del Test
[Body Rewrite]
http-response-jq ^https://d\.test/ '.'
http-response-jq ^https://d\.test/ '.'
[Script]
name = type=http-response, pattern="(?i:^https://e\.test/item/\d{2,4})", script-path=https://other.test/a.js
#disabled = type=http-request, pattern=^https://f\.test/, script-path=https://other.test/b.js
timer = type=cron, cronexp="0 8 * * *", script-path=https://other.test/x.js
[MITM]
hostname = %APPEND% first.example.org, a.test, b.test
"""
        items = audit_module(module, "one.sgmodule")
        self.assertEqual({r["detail"] for r in items},
                         {"second.example.org", "nested.example.org", "c.test", "d.test", "e.test", "f.test"})
        self.assertEqual(next(r["lines"] for r in items if r["detail"] == "d.test"), [11, 12])
        self.assertTrue(all(r["kind"] == "mitm-uncovered" for r in items))

    def test_ports_exclusion_precedence_and_globs(self):
        entries = ["-excluded.test", "*.TEST", "api?.example:8443", "any.net:0", "<ip-address>"]
        self.assertFalse(covered("excluded.test", entries))
        self.assertTrue(covered("excluded.test", entries[::-1]))
        self.assertTrue(covered("a.b.test", entries))
        self.assertFalse(covered("a.b.test:8443", entries))
        self.assertTrue(covered("api2.example:8443", entries))
        self.assertFalse(covered("api22.example:8443", entries))
        self.assertTrue(covered("any.net:1234", entries))
        self.assertTrue(covered("192.0.2.1", entries))
        self.assertFalse(covered("example", entries))

    def test_bounded_finite_expansion_and_unknown_authority(self):
        self.assertEqual(targets(r"(?:cdn|api)\.example(:443)?"), ["api.example", "cdn.example"])
        self.assertEqual(len(targets(r"img\d?\.example")), 11)
        for host in [r"(a|b|c|d|e|f|g|h|i)\d\.test", r".+\.test", r"{{{Domain}}}", r"[x", "a" * 513]:
            self.assertEqual(targets(host), [])
            self.assertEqual(list(inspect_pattern("^https://" + host + "/", []))[0][0], "mitm-unresolved")
        self.assertEqual(list(inspect_pattern(r"^http://x\.example/path", [])), [])

    def test_regex_hints_are_specific_and_do_not_rewrite_input(self):
        cases = [
            (r"(?i:^https?:\/\/a\.test\/api\.do\?cmd=one)", [("regex-first-query-key", "cmd")]),
            (r"(?i)^https://a\.test/boot$", [("regex-path-end", "/boot")]),
            (r"^http?://a\.test/path", [("regex-http-typo", "http?")]),
            (r"^https://a\.test/path\?x=.*$", [("regex-first-query-key", "x")]),
            (r"^https://a\.test/path(?:\?.*)?$", []),
            (r"^https://a\.test/path\?.*cmd=1", []),
            (r"^https://a\.test/path\$", []),
            (r"^https://a\.test/path[?&]cmd=1", []),
        ]
        for pattern, expected in cases:
            with self.subTest(pattern=pattern):
                self.assertEqual(list(inspect_pattern(pattern, ["a.test"])), expected)

    def test_report_deterministic_aggregated_and_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                audit_modules(root)
            text = "[URL Rewrite]\n^https://demo\\.test/test$ _ reject\n"
            for name in ("B", "A"):
                (root / (name + ".sgmodule")).write_text(text, encoding="utf-8")
            path = root / "reports" / "audit.json"
            with patch.object(sys, "argv", ["audit", "--surge-dir", tmp, "--report-path", str(path)]), \
                    patch("builtins.print"):
                main()
            report = json.loads(path.read_text())
            self.assertEqual(report, audit_modules(root))
            self.assertEqual(report["summary"]["mitm-uncovered"], 2)
            self.assertEqual(report["modules_with_hints"], 2)
            self.assertEqual(report["findings"][0]["module"], "A.sgmodule")
            self.assertEqual((root / "A.sgmodule").read_text(), text)
