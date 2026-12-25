from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import convert_kelee_to_surge as converter
import kelee_resources as resources
from check_remote_scripts import audit_script
from fetch_kelee_modules import validate_plugin_list
from validate_surge_modules import SurgeValidationError, validate_surge_modules


SCRIPT = resources.HUB_JS + "sample/entry.js"
NODE = resources.HUB_JS + "NodeLinkCheck/NodeLinkCheck.js"
LOCAL = "http://10.1.2.3:8000/build/data.zip"
PUBLIC = "https://cdn.example.org/files/demo.zip"


def script(url: str) -> str:
    return '[Script]\nresponse if ${url} ~= /test/ then script("' + url + '") with tag="Example"\n'


class KeleeResourcesTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(tmp))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.network = self.enterContext(patch.object(resources._OPENER, "open", side_effect=AssertionError("offline")))
        Path("Loon").mkdir()
        self.module = Path("Surge/Sample.sgmodule")
        self.report = Path("Surge/convert-report.json")

    def publish(self, source: str):
        path = Path("Loon/Sample.lpx")
        path.write_text("#!name=Sample\n" + source)
        raw = path.read_bytes()
        converter.convert_kelee_to_surge("Loon", "Surge", str(self.report))
        self.assertEqual(path.read_bytes(), raw)
        return json.loads(self.report.read_text())

    def test_preserve_attribution_and_rules_but_reject_reinserted_metadata_links(self):
        report = self.publish(f"#!author=A[{LOCAL}], B[{PUBLIC}]\n#!homepage={LOCAL}\n#!openUrl={LOCAL}\n"
                              f"#!icon={PUBLIC}\n[Rule]\nIP-CIDR,10.0.0.0/8,DIRECT\n")
        text = self.module.read_text()
        self.assertIn(f"#!author=A, B[{PUBLIC}]\n", text)
        self.assertIn("#!icon=" + PUBLIC, text)
        self.assertNotIn(LOCAL, text)
        self.assertIn("10.0.0.0/8", text)
        self.assertEqual(report["items"][0]["kind"], "metadata-link-removed")
        self.module.write_text(f"#!homepage={LOCAL}\n" + text)
        with self.assertRaisesRegex(SurgeValidationError, "non-public metadata"):
            validate_surge_modules("Loon", "Surge", str(self.report))

    def test_embedded_lan_urls_exclude_entire_module_and_recover_when_removed(self):
        for prefix in (resources.LEGACY_JS, resources.HUB_JS):
            url = prefix + "sample/test.js"
            source = "[Rule]\nDOMAIN,example.org,REJECT\n" + script(url)
            buf = ('const resource = "' + LOCAL.replace("/", r"\/") + '"').encode()
            with patch.object(converter, "fetch_script_source", return_value=buf) as fetch:
                report = self.publish(source)
            fetch.assert_called_once_with(url)
            self.assertEqual(report["items"][-1]["reason"], "non-public-resource")
            self.assertEqual(report["items"][-1]["script_sha256"], hashlib.sha256(buf).hexdigest())
            self.assertFalse(self.module.exists())
            with patch.object(converter, "fetch_script_source", return_value=b'const uri="http://localhost:8000/tool"'):
                self.assertEqual(self.publish(source)["converted"], 1)
            self.assertIn("script-path=" + url, self.module.read_text())

    def test_unknown_html_empty_timeout_and_changed_node_adapter_preserve_last_good(self):
        self.publish("[Rule]\nDOMAIN,keep.test,REJECT\n")
        before = {p: p.read_bytes() for p in Path("Surge").iterdir()}
        for content, instruction in (
            (b"", script(SCRIPT)), (b"<!DOCTYPE html><html></html>", script(SCRIPT)),
            (TimeoutError("interrupted"), script(SCRIPT)),
            (b"// changed", '[Script]\ngeneric then script("' + NODE + '")\n'),
        ):
            with self.subTest(content=content), patch.object(converter, "fetch_script_source", side_effect=[content]), \
                    self.assertRaisesRegex(RuntimeError, "script-verification"):
                self.publish(instruction)
            self.assertEqual({p: p.read_bytes() for p in Path("Surge").iterdir()}, before)

    def test_migrated_generic_keeps_policy_and_requires_current_bytes(self):
        data = b"// reviewed NodeLinkCheck"
        with patch.object(converter, "NODE_LINK_CHECK_SHA256", hashlib.sha256(data).hexdigest()), \
                patch.object(converter, "fetch_script_source", return_value=data) as fetch:
            for line in ('generic then script("' + NODE + '")', "generic script-path=" + NODE):
                self.assertEqual(self.publish("[Script]\n" + line)["converted"], 1)
                text = self.module.read_text()
                self.assertIn("#!arguments=Policy:PROXY", text)
                self.assertIn('argument="policy={{{Policy}}}"', text)
                self.assertIn("script-path=" + NODE, text)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(self.publish('[Script]\ngeneric then script("' + NODE + '?v=1")')["excluded"], 1)
            self.assertEqual(fetch.call_count, 2)

    def test_inline_base64_script_and_file_links_exclude_before_download(self):
        body = json.dumps({"data": {"url": LOCAL}})
        encoded = base64.b64encode(body.encode()).decode()
        rewrite = '[Rewrite]\nresponse if ${url} ~= /example/ then '
        for example in (script(LOCAL),
                        rewrite + f'response.body.mock_file("json", "{LOCAL}", 200)',
                        rewrite + f'response.body.mock("json", {json.dumps(body)}, 200)',
                        rewrite + f'response.body.mock("json", "{encoded}", 200, true)'):
            with self.subTest(example=example):
                report = self.publish(example)
                self.assertEqual(report["items"][-1]["reason"], "non-public-resource")
                self.assertFalse(self.module.exists())
        with self.assertRaises(RuntimeError):
            self.publish("[Rule]\nUNKNOWN,example.test,REJECT\n" + script(LOCAL))
        self.network.assert_not_called()

    def test_direct_download_redirect_and_jq_reject_literal_local_hosts(self):
        for host in ("localhost", "localhost.", "127.0.0.1", "127.1", "[::1]", "[::ffff:10.1.1.1]",
                     "192.168.1.1", "172.31.1.2", "169.254.1.2", "[fd00::1]", "test.local"):
            url = f"http://{host}/file"
            with self.subTest(host=host), self.assertRaises(ValueError):
                resources.open_resource(urllib.request.Request(url), timeout=1)
        with self.assertRaises(RuntimeError):
            validate_plugin_list({"lists": [{"url": LOCAL}]}, 0)
        with self.assertRaises(ValueError):
            resources._CheckedRedirect().redirect_request(urllib.request.Request(PUBLIC), None, 302, "", {}, LOCAL)
        with patch.object(converter, "fetch_jq_path") as loader:
            for rule in ('response if ${url} ~= /x/ then response.json.jq_file("' + LOCAL + '")',
                         '^https://example.org response-body-json-jq jq-path=' + LOCAL):
                with self.subTest(rule=rule), self.assertRaises(RuntimeError):
                    self.publish("[Rewrite]\n" + rule)
            loader.assert_not_called()
        self.network.assert_not_called()

    def test_remote_audit_does_not_follow_embedded_links(self):
        with patch("check_remote_scripts.download_script", return_value=(LOCAL.encode(), SCRIPT, "text/plain")) as load:
            item = audit_script(SCRIPT, [], 1, "test")
        self.assertEqual(item["status"], "needs-review")
        self.assertIn("non-public-resource", [hit["api"] for hit in item["api_hits"]])
        self.assertEqual(load.call_count, 1)
        self.network.assert_not_called()

    def test_embedded_matchers_are_not_partial_numeric_hostnames(self):
        for matcher in (r"/^http:\/\/119\.29\.29\.90\//", r"/^https:\/\/95598\.csg\.cn\//", r"/https:\/\/.*\.test/"):
            self.assertFalse(resources.has_local_link(matcher))
        for link in ("http://127.1", "https://[fd00::1]:9000", r"http:\/\/192.168.20.1\/file",
                     "http://tool.local", "http://[::ffff:10.0.0.1]/"):
            self.assertTrue(resources.has_local_link(f'const u = "{link}"'))

    def test_validator_rechecks_edited_script_path_and_encoded_response(self):
        original = json.dumps({"file": PUBLIC})
        self.publish(script(PUBLIC) + '[Rewrite]\nresponse if ${url} ~= /file/ then response.body.mock("json", '
                     + json.dumps(original) + ', 200)')
        text = self.module.read_text()
        changed = original.replace(PUBLIC, LOCAL)
        def encode(value):
            return base64.b64encode(value.encode()).decode()

        for modified in (text.replace(PUBLIC, LOCAL), text.replace(encode(original), encode(changed))):
            self.assertNotEqual(modified, text)
            self.module.write_text(modified)
            with self.assertRaisesRegex(SurgeValidationError, "non-public"):
                validate_surge_modules("Loon", "Surge", str(self.report))
