"""Offline conversion, admission and tamper checks for the December rules."""
from __future__ import annotations

import contextlib
from dataclasses import replace
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import convert_kelee_to_surge as converter
import script_v2_compat as compat
from fetch_kelee_modules import fetch_kelee_modules
from surge_syntax import SCRIPT_REQUIREMENT
from validate_surge_modules import SurgeValidationError, validate_surge_modules


class DecemberTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch("kelee_resources._OPENER.open", side_effect=AssertionError("offline test")))
        Path("Loon").mkdir()
        self.raw = Path("Loon/Sample.lpx")
        self.output = Path("Surge/Sample.sgmodule")
        self.report = "Surge/convert-report.json"

    def publish(self, source):
        self.raw.write_text("#!name=Sample\n" + source + "\n")
        converter.convert_kelee_to_surge("Loon", "Surge", self.report)
        return json.loads(Path(self.report).read_text())

    def reject_tamper(self, old, new):
        before = self.output.read_text()
        self.assertIn(old, before)
        self.output.write_text(before.replace(old, new, 1))
        with self.assertRaises(SurgeValidationError):
            validate_surge_modules("Loon", "Surge", self.report)
        self.output.write_text(before)

    def test_host_preserves_address_and_resolver_order(self):
        self.publish('''[Host]
WWW.Example.net = "192.0.2.1,2001:0db8::1"
*.cdn.example.net = server:"1.1.1.1,https://dns.example.org/dns-query"
assets.example.org = edge.example.net, server="quic://dns.example.org,h3://dns.example.net/dns-query"
single.example.org = server:system
alias.example.net = target.example.org
''')
        text = self.output.read_text()
        self.assertIn("CORE_VERSION>=6010000", text)
        self.assertIn("www.example.net = 192.0.2.1, 2001:db8::1", text)
        self.assertIn("*.cdn.example.net = server:1.1.1.1, https://dns.example.org/dns-query", text)
        self.assertIn("edge.example.net, server:quic://dns.example.org, h3://dns.example.net/dns-query", text)
        self.reject_tamper("192.0.2.1, 2001:db8::1", "2001:db8::1, 192.0.2.1")
        self.reject_tamper("server:system", "server:1.1.1.1")
        self.reject_tamper("server:quic", "server=quic")
        self.reject_tamper("alias.example.net = target.example.org", "")

    def test_unverified_host_is_not_silently_dropped(self):
        for entry in (
            "ssid:My WiFi = server:system", "x.net = ip-mode:v4-only", "x.net = 1.1.1.1, use-in-proxy=true",
            "x.net = target.net\ntarget.net = 192.0.2.1", "x.net = 1.1.1.1\nX.NET = 1.1.1.1",
            "192.0.2.1 = 192.0.2.2", "*.test.net = 192.0.2.2\nx.test.net = 192.0.2.1",
            'x.net = server:"1.1.1.1,system"', 'x.net = t.net, server="system,1.1.1.1"',
            "x.net = a.alias.org\n*.alias.org = 192.0.2.2", "x.net = ${variable}",
        ):
            with self.subTest(entry=entry):
                report = self.publish(f"[Host]\n{entry}\n[Rule]\nDOMAIN,a.net,DIRECT")
                self.assertEqual(report["excluded"], 1)
                self.assertIn("module-excluded", {item["kind"] for item in report["items"]})
                self.assertFalse(self.output.exists())

    def test_malformed_host_still_blocks_an_excluded_module(self):
        for entry in ("999.999.999.2", "192.0.2.1,192.0.2.2", 'server:"1.1.1.1,"',
                      "server:https://", "server:https://dns.test:bad", "target.net, server:1.1.1.1"):
            with self.subTest(entry=entry), self.assertRaisesRegex(RuntimeError, "unsupported-host"):
                self.publish("[Host]\nssid:WiFi = server:system\nx.net = " + entry)

    def test_reflect_and_shadowed_entries(self):
        self.assertEqual(self.publish("[IP Rewrite]\n192.0.2.1 = reflect\n192.0.2.1 = drop")["excluded"], 1)
        self.publish("[IP Rewrite]\n192.0.2.1 = drop\n192.0.2.1 = reflect")
        self.assertNotIn("reflect", self.output.read_text())
        self.reject_tamper(" = drop", " = reflect")
        self.reject_tamper(" = drop", " = reject")
        with self.assertRaisesRegex(RuntimeError, "unsupported-ip-rewrite"):
            self.publish("[IP Rewrite]\n192.0.2.1 = reflect\n192.0.2.1 = bad")

    def test_plain_no_drop_only(self):
        self.publish("[Rule]\nDOMAIN,x.net,REJECT-NO-DROP,pre-matching")
        self.assertIn("REJECT-NO-DROP,pre-matching,extended-matching", self.output.read_text())
        for policy in ("REJECT-TINYGIF-NO-DROP", "REJECT-DICT-NO-DROP"):
            self.assertEqual(self.publish("[Rule]\nURL-REGEX,x," + policy)["excluded"], 1)

    def test_rule_fields_never_shift(self):
        for rule in ("DOMAIN,,DIRECT,REJECT", "DOMAIN,x.net,REJECT,", "DOMAIN,x.net,,REJECT",
                     "URL-REGEX,x,REJECT-IMG,bad", "URL-REGEX,,REJECT-DICT",
                     "AND,((DOMAIN,a.net),,(DOMAIN,b.net)),REJECT"):
            with self.subTest(rule=rule), self.assertRaisesRegex(RuntimeError, "unsupported-rule"):
                self.publish("[Rule]\n" + rule)
        self.publish("[Rule]\nDOMAIN,x.net,DIRECT")
        self.reject_tamper("x.net,DIRECT", "x.net,,DIRECT")

    def test_interval_avoids_collisions_and_is_limited_to_remote_files(self):
        self.publish('''[Argument]
MapLocalInterval=input, "text"
[Rewrite]
response if ${url} ~= /remote/ then response.body.mock_file("text", "https://example.com/a.txt")
request if ${url} ~= /other/ then reject_dict(200)''')
        text = self.output.read_text()
        self.assertIn("MapLocalInterval2:86400", text)
        self.assertIn("CORE_VERSION>=6013000", text)
        suffix = " update-interval={{{MapLocalInterval2}}}"
        self.assertEqual(text.count(suffix), 1)
        self.reject_tamper(suffix, "")
        self.reject_tamper("86400", "60")
        self.reject_tamper("6013000", "6010000")
        self.reject_tamper("example.com/a.txt", "example.com/b.txt")
        self.reject_tamper("data-type=base64", "data-type=base64" + suffix)

    def test_legacy_file_has_interval_and_invalid_location_is_fatal(self):
        mock = '[Rewrite]\n^https://example.net/x mock-response-body data-type=json data-path="https://example.org/data" status-code=200'
        self.publish(mock)
        self.assertIn("update-interval={{{MapLocalInterval}}}", self.output.read_text())
        self.reject_tamper("example.org/data", "example.org/other")
        for bad in ("example.org:bad", "example.org:0", "user@example.org"):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                self.publish(mock.replace("example.org", bad))

    def test_report_rejects_invalid_types(self):
        report = self.publish("[Rule]\nDOMAIN,x.net,DIRECT")
        for key, value in (("total", True), ("converted", []), ("warnings", "0"), ("items", [None])):
            Path(self.report).write_text(json.dumps({**report, key: value}))
            with self.subTest(key=key), self.assertRaises(SurgeValidationError):
                validate_surge_modules("Loon", "Surge", self.report)

    def test_bilibili_enable_and_json_share_a_boolean(self):
        uri = compat.BASE + "Bilibili/Bilibili_proto_"
        original = {url: entry for url, entry in compat.VERIFIED_OBJECT_ADAPTERS.items() if url.startswith(uri)}
        self.assertEqual(len(original), 2)
        source = '''[Argument]
sponsorBlock=switch, false, true
optimizeRequest=switch, true, false
purifyComment=switch, true, false
displayUpList=select, "show", "hide", "auto"
logLevel=select, "off", "error", "warn", "info", "debug"
[Script]
request if ${url} ~= /seg/ then script("URIrequest_kokoryh.js", {${logLevel}}) with enable=${sponsorBlock}, tag="Seg"
request if ${url} ~= /req/ then script("URIrequest_kokoryh.js", {${purifyComment}, ${logLevel}}) with enable=${optimizeRequest}, tag="Req"
response if ${url} ~= /res/ then script("URIresponse_kokoryh.js", {${displayUpList}, ${purifyComment}, ${sponsorBlock}, ${logLevel}}) with tag="Res"
'''.replace("URI", uri)
        with patch.object(converter, "fetch_script_source", return_value=b"changed"), self.assertRaises(RuntimeError):
            self.publish(source)
        digest = hashlib.sha256(b"reviewed").hexdigest()
        adapters = {url: replace(entry, sha256=digest) for url, entry in original.items()}
        with patch.dict(compat.VERIFIED_OBJECT_ADAPTERS, adapters), \
                patch.object(converter, "fetch_script_source", return_value=b"reviewed") as fetch:
            report = self.publish(source)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(report["converted"], 1)
        lines = self.output.read_text().split("[Script]\n")[1].strip().splitlines()
        self.assertEqual([SCRIPT_REQUIREMENT.search(line)[1] for line in lines[:2]], ["sponsorBlock", "optimizeRequest"])
        self.assertIsNone(SCRIPT_REQUIREMENT.search(lines[2]))
        for sponsor, optimize, purify, display, log in itertools.product(
            (True, False), (True, False), (True, False), ("show", "hide", "auto"), ("off", "error", "warn", "info", "debug")
        ):
            values = dict(sponsorBlock=sponsor, optimizeRequest=optimize, purifyComment=purify, displayUpList=display, logLevel=log)
            active = {}
            for line in lines:
                gate = SCRIPT_REQUIREMENT.search(line)
                if gate and not values[gate[1]]:
                    continue
                name, props = SCRIPT_REQUIREMENT.sub("", line).split(" = ", 1)
                template = json.loads(converter.parse_properties(props)["argument"])
                active[name] = json.loads(re.sub(r"\{\{\{(\w+)\}\}\}", lambda m: str(values[m[1]]).lower(), template))
            self.assertEqual("Seg" in active, sponsor)
            self.assertEqual("Req" in active, optimize)
            self.assertIs(active["Res"]["sponsorBlock"], sponsor)
            self.assertIs(active["Res"]["purifyComment"], purify)
            self.assertEqual(active["Res"]["displayUpList"], display)
            self.assertEqual(active["Res"]["logLevel"], log)
        self.reject_tamper(" #!REQUIREMENT ('{{{sponsorBlock}}}'=='true')", "")
        self.reject_tamper("sponsorBlock:false", "sponsorBlock:true")
        self.reject_tamper("{{{purifyComment}}}", "{{{sponsorBlock}}}")
        self.reject_tamper("response_kokoryh.js", "other.js")

    def test_weatherkit_free_form_token_cannot_round_trip(self):
        url = "https://github.com/NSRingo/WeatherKit/releases/download/v3.1.0/response.bundle.js"
        # The bundle splits on & and on = (limit 2). No URL decoding follows.
        for token in ("a=b", "a&b"):
            decoded = ("Token=" + token).split("&")[0].split("=")[1]
            self.assertNotEqual(decoded, token)
            report = self.publish('[Argument]\nToken=input, "' + token + '"\n[Script]\n'
                                  'response if ${url} ~= /weather/ then script("' + url + '", {${Token}})')
            self.assertEqual(report["excluded"], 1)
            self.assertIn("WeatherKit v3.1.0", str(report["items"]))

    def test_no_empty_source_or_overlapping_output(self):
        self.output.parent.mkdir()
        self.output.write_text("previous")
        with self.assertRaises(RuntimeError):
            converter.convert_kelee_to_surge("Loon", "Surge", self.report)
        self.raw.write_text("[Rule]\nDOMAIN,example.net,DIRECT")
        Path("link").symlink_to("Surge", target_is_directory=True)
        for target, report in ((".", self.report), ("Loon", self.report), ("Loon/new", self.report),
                               ("link", self.report), ("Surge", "Loon/report.json"),
                               ("Surge", "Surge/modules.index.json"), ("Surge", "Surge/Sample.sgmodule")):
            with self.subTest(target=target, report=report), self.assertRaises(RuntimeError):
                converter.convert_kelee_to_surge("Loon", target, report)
        self.assertEqual(self.output.read_text(), "previous")

    def test_replacement_failure_rolls_back_together(self):
        original = os.replace
        def interrupt(src, dst):
            if src.name == "candidate" and dst.name == "report.json":
                raise OSError("interrupted")
            original(src, dst)

        self.report = "reports/report.json"
        self.publish("[Rule]\nDOMAIN,old.net,REJECT")
        def snapshot():
            return {p: p.read_bytes() for path in ("Surge", "reports") for p in Path(path).iterdir()}
        previous = snapshot()
        with patch("stable_output.os.replace", side_effect=interrupt), self.assertRaisesRegex(OSError, "interrupted"):
            self.publish("[Rule]\nDOMAIN,new.net,REJECT")
        self.assertEqual(snapshot(), previous)

    def test_upstream_filename_collisions_do_not_overwrite(self):
        plugins = [{"url": "https://example.org/" + name} for name in ("Test.lpx", "test.lpx")]
        with patch("fetch_kelee_modules.download_bytes", side_effect=[json.dumps({"lists": plugins}).encode(), b"A", b"B"]):
            fetch_kelee_modules("https://example.org", "Loon")
        self.assertEqual({p.read_bytes() for p in Path("Loon").glob("*.lpx")}, {b"A", b"B"})
        plugins[0]["url"] = "https://example.org/list.json"
        with patch("fetch_kelee_modules.download_bytes", return_value=json.dumps({"lists": plugins}).encode()), \
                self.assertRaisesRegex(RuntimeError, "filename"):
            fetch_kelee_modules("https://example.org", "Loon")
        self.assertEqual({p.read_bytes() for p in Path("Loon").glob("*.lpx")}, {b"A", b"B"})
