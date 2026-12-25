from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from convert_kelee_to_surge import (  # noqa: E402
    convert_file,
    convert_kelee_to_surge,
    convert_mock_response_options,
    convert_path_to_jq_array,
    format_surge_argument_default,
)
from fetch_kelee_modules import plugin_url, validate_plugin_list  # noqa: E402
from loon_rewrite_v2 import RewriteV2Error, parse_rewrite_v2_line  # noqa: E402
from validate_surge_modules import module_arguments, validate_section_line, validate_surge_modules  # noqa: E402


class ConvertMockResponseOptionsTest(unittest.TestCase):
    def test_json_mock_body_is_encoded_as_surge_base64_data(self) -> None:
        body = '{"code":0,"msg":""}'
        encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")

        converted = convert_mock_response_options(f'data-type=json data="{body}" status-code=200')

        self.assertEqual(
            converted,
            f'data-type=base64 data="{encoded}" status-code=200 header="Content-Type:application/json"',
        )

    def test_loon_base64_mock_flag_becomes_surge_base64_data_type(self) -> None:
        converted = convert_mock_response_options('data-type=text data="AAAAAAA=" mock-data-is-base64=true')

        self.assertEqual(converted, 'data-type=base64 data="AAAAAAA=" status-code=200')

    def test_empty_text_mock_gets_explicit_surge_data_and_content_type(self) -> None:
        converted = convert_mock_response_options("data-type=text")

        self.assertEqual(
            converted,
            'data-type=text data="" status-code=200 header="Content-Type:text/plain"',
        )

    def test_json_mock_file_keeps_json_content_type(self) -> None:
        converted = convert_mock_response_options(
            'data-type=json data-path="https://example.com/response.json" status-code=200'
        )

        self.assertEqual(
            converted,
            'data-type=file data="https://example.com/response.json" status-code=200 '
            'header="Content-Type:application/json"',
        )

    def test_status_below_surge_map_local_range_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "200 and 999"):
            convert_mock_response_options('data-type=text data="" status-code=199')

    def test_status_above_surge_map_local_range_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "200 and 999"):
            convert_mock_response_options('data-type=text data="" status-code=1000')


class ConvertJsonPathTest(unittest.TestCase):
    def test_supported_paths_keep_exact_segments(self) -> None:
        cases = {
            "data.ads": ["data", "ads"],
            ".data.ads": ["data", "ads"],
            "Result.cards[4]": ["Result", "cards", 4],
            "data[0][1].ad": ["data", 0, 1, "ad"],
            "[0].ad": [0, "ad"],
            "data[-1]": ["data", -1],
            "0": ["0"],
            "data.resp_map./teenager/api/info": ["data", "resp_map", "/teenager/api/info"],
            'data["/service/settings/v3/"].body': ["data", "/service/settings/v3/", "body"],
            "data['ad.config']": ["data", "ad.config"],
            'data[""]': ["data", ""],
            "result.quark-countdown-2025": ["result", "quark-countdown-2025"],
        }
        for path, segments in cases.items():
            with self.subTest(path=path):
                self.assertEqual(json.loads(convert_path_to_jq_array(path)), segments)

    def test_malformed_paths_are_rejected_instead_of_shortened(self) -> None:
        for path in (
            "", ".", "..data", "data.", "data..ads", "data.[0]", "data[0].",
            "data[]", "data[ ]", "data[0", "data[0]]", "data[0]ads", "data.ads]",
            'data["ads"', 'data["ads"]tail', "data[ads]", "data[1.5]", "data[*]",
            "data[0:2]", "data. ads", "data\tads", "data\x00ads", r"data\.ads",
            'data["a]b"]', r'data["a\"b"]',
        ):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "JSON key path"):
                convert_path_to_jq_array(path)


class ValidatePluginListTest(unittest.TestCase):
    def test_import_preserves_the_exact_upstream_url_for_loon_source_hashing(self) -> None:
        source = "https://example.com/A%2BB.lpx?key=A%2BB&value=1+2#ref"
        prefix = "loon://import?plugin="
        for entry in (source, prefix + source, prefix + quote(source, safe="")):
            with self.subTest(entry=entry):
                self.assertEqual(plugin_url(entry), source)

    def test_valid_list_is_returned(self) -> None:
        plugins = [{"url": "https://example.com/one.lpx"}, {"url": "loon://import?plugin=https://example.com/two.lpx"}]

        self.assertEqual(validate_plugin_list({"lists": plugins}, previous_count=2), plugins)

    def test_empty_or_invalid_list_is_rejected(self) -> None:
        for data in (
            {"lists": []},
            {"lists": [{}]},
            {"lists": ["https://example.com/one.lpx"]},
            {"lists": [{"url": "file:///tmp/one.lpx"}]},
        ):
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                validate_plugin_list(data, previous_count=2)

    def test_duplicate_source_urls_are_rejected(self) -> None:
        data = {
            "lists": [
                {"url": "https://example.com/one.lpx"},
                {"url": "loon://import?plugin=https%3A%2F%2Fexample.com%2Fone.lpx"},
            ]
        }

        with self.assertRaisesRegex(RuntimeError, "duplicate module URL"):
            validate_plugin_list(data, previous_count=2)

    def test_large_drop_requires_an_explicit_override(self) -> None:
        plugins = [{"url": f"https://example.com/{index}.lpx"} for index in range(7)]

        with self.assertRaisesRegex(RuntimeError, "dropped from 10 to 7"):
            validate_plugin_list({"lists": plugins}, previous_count=10)
        self.assertEqual(
            validate_plugin_list({"lists": plugins}, previous_count=10, allow_large_drop=True),
            plugins,
        )


class ConvertFileTest(unittest.TestCase):
    def convert_lpx_result(self, content: str) -> tuple[str | None, list[dict[str, str]]]:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            input_path = root / "Sample.lpx"
            output_root = root / "Surge"
            output_root.mkdir()
            input_path.write_text(content, encoding="utf-8")

            report: list[dict[str, str]] = []
            manifest = convert_file(input_path, output_root, report, {})
            if manifest is None:
                return None, report
            output = (output_root / manifest["output"]).read_text(encoding="utf-8")
            return output, report

    def convert_lpx(self, content: str) -> tuple[str, list[dict[str, str]]]:
        output, report = self.convert_lpx_result(content)
        self.assertIsNotNone(output)
        assert output is not None
        return output, report

    def test_unsupported_module_rule_policy_excludes_the_whole_module(self) -> None:
        for policy in ("UNMAPPED-GROUP", "REJECT-UNKNOWN"):
            with self.subTest(policy=policy):
                output, report = self.convert_lpx_result(
                    f"""#!name=Sample

[Rule]
DOMAIN,blocked.example.com,{policy}
DOMAIN,ads.example.com,REJECT
"""
                )

                self.assertIsNone(output)
                self.assertEqual([item["kind"] for item in report], ["module-excluded"])
                self.assertIn(policy, report[0]["message"])

    def test_supported_module_rule_policies_are_preserved(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rule]
DOMAIN,direct.example.com,DIRECT
DOMAIN,ads.example.com,REJECT
DOMAIN,image.example.com,REJECT-TINYGIF
DOMAIN,early.example.com,REJECT-DROP,pre-matching
"""
        )

        self.assertIn("DOMAIN,direct.example.com,DIRECT,extended-matching", output)
        self.assertIn("DOMAIN,ads.example.com,REJECT,extended-matching\n", output)
        self.assertIn("DOMAIN,image.example.com,REJECT-TINYGIF,extended-matching\n", output)
        self.assertIn("DOMAIN,early.example.com,REJECT-DROP,pre-matching,extended-matching\n", output)
        self.assertIn("#!requirement=CORE_VERSION>=6008000", output)
        self.assertEqual(report, [])

    def test_domain_extended_matching_uses_base_feature_requirement(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rule]
DOMAIN,direct.example.com,DIRECT
"""
        )

        self.assertIn("#!requirement=CORE_VERSION>=20", output)
        self.assertEqual(report, [])

    def test_url_regex_extended_matching_uses_conservative_modern_requirement(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rule]
URL-REGEX,^https:\/\/example\.com,DIRECT
'''
        )

        self.assertIn(r"URL-REGEX,^https:\/\/example\.com,DIRECT,extended-matching", output)
        self.assertIn("#!requirement=CORE_VERSION>=6008000", output)
        self.assertEqual(report, [])

    def test_verified_loon_ipasn_rule_is_renamed_and_marked(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rule]
IPASN,13335,REJECT
"""
        )

        self.assertIn("IP-ASN,13335,REJECT\n", output)
        self.assertEqual(report, [])

    def test_unknown_rule_type_is_a_fatal_report(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rule]
LOON-ONLY,value,REJECT
"""
        )

        self.assertNotIn("LOON-ONLY", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rule"])

    def test_unknown_rule_option_is_a_fatal_report(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rule]
DOMAIN,blocked.example.com,REJECT,loon-only-option
"""
        )

        self.assertNotIn("loon-only-option", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rule"])

    def test_unknown_non_empty_section_is_a_fatal_report(self) -> None:
        _, report = self.convert_lpx(
            """#!name=Sample

[UnknownHostSection]
example.com = 192.0.2.1
"""
        )

        self.assertEqual([item["kind"] for item in report], ["unsupported-section"])

    def test_reject_200_maps_to_an_empty_body(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/ads\.example\.com reject-200
'''
        )

        self.assertIn('data-type=text data="" status-code=200', output)
        self.assertNotIn('data=" "', output)
        self.assertEqual(report, [])

    def test_json_replace_jq_guard_handles_missing_parent_paths(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Rewrite]
^https://api.example.com/config response-body-json-replace data.flags.enabled true
"""
        )

        self.assertIn(
            'http-response-jq ^https://api.example.com/config '
            '\'if (try (getpath(["data","flags"]) | has("enabled")) catch false) '
            'then (setpath(["data","flags","enabled"]; true)) else . end\'',
            output,
        )
        self.assertEqual(report, [])

    def test_enable_scripts_use_surge_comment_toggles(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Capture=select, false, true, tag=Capture
Run=select, true, false, tag=Run
Cron=select, "0 1 * * *", "0 2 * * *", tag=Cron

[Script]
http-request ^https://capture.example.com script-path=https://example.com/capture.js, tag=Capture, enable={Capture}
http-response ^https://run.example.com script-path=https://example.com/run.js, tag=Run, enable={Run}
cron {Cron} script-path=https://example.com/cron.js, tag=Cron, enable={Run}
"""
        )

        self.assertIn("{{{Capture}}}Capture = type=http-request", output)
        self.assertIn("{{{Run}}}Run = type=http-response", output)
        self.assertIn('{{{Run}}}Cron = type=cron, cronexp="{{{Cron}}}"', output)
        self.assertIn("#!arguments=Capture:#,Run,Cron:0 1 * * *", output)
        self.assertEqual(
            [item["kind"] for item in report],
            ["script-enable-toggle-emitted", "script-enable-toggle-emitted", "script-enable-toggle-emitted"],
        )

    def test_argument_names_and_defaults_use_current_surge_table_syntax(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Client.Mode=select, "two words", compact, tag=Mode

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, tag=Sample, argument={Client.Mode}
"""
        )

        self.assertIn("#!arguments=Client_Mode:two words", output)
        self.assertIn('argument="{{{Client_Mode}}}"', output)
        self.assertIn("#!requirement=CORE_VERSION>=20", output)
        self.assertEqual(report, [])

    def test_argument_name_normalization_collision_is_fatal(self) -> None:
        output, report = self.convert_lpx_result(
            """#!name=Sample

[Argument]
Client.Mode=select, compact, full, tag=First
Client-Mode=select, compact, full, tag=Second

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, tag=Sample, argument={Client.Mode}
"""
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["argument-name-collision"])

    def test_argument_default_with_comma_is_quoted_and_requires_modern_surge(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Value=input, "one,two", tag=Value

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, tag=Sample, argument={Value}
"""
        )

        self.assertIn('#!arguments=Value:"one,two"', output)
        self.assertIn("#!requirement=CORE_VERSION>=6008000", output)
        self.assertEqual(report, [])

    def test_argument_default_with_comma_escapes_backslashes(self) -> None:
        self.assertEqual(format_surge_argument_default("one,two\\"), '"one,two\\\\"')

    def test_unused_argument_is_removed_and_reported(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Used=input, value, tag=Used
Unused=input, old, tag=Unused

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, tag=Sample, argument={Used}
"""
        )

        self.assertIn("#!arguments=Used:value", output)
        self.assertNotIn("Unused", output)
        self.assertEqual([item["kind"] for item in report], ["argument-unused-dropped"])

    def test_system_metadata_is_mapped_to_supported_surge_values(self) -> None:
        ios_output, ios_report = self.convert_lpx(
            """#!name=Sample
#!system=iOS, iPadOS

[Rule]
DOMAIN,example.com,DIRECT
"""
        )
        universal_output, universal_report = self.convert_lpx(
            """#!name=Sample
#!system=iOS, iPadOS, macOS, watchOS

[Rule]
DOMAIN,example.com,DIRECT
"""
        )

        self.assertIn("#!system=ios", ios_output)
        self.assertNotIn("#!system=", universal_output)
        self.assertEqual(ios_report, [])
        self.assertEqual(universal_report, [])

    def test_body_rewrite_and_map_local_emit_core_requirement(self) -> None:
        body_output, body_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com response-body-replace-regex old new
'''
        )
        map_output, map_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com reject-dict
'''
        )

        self.assertIn("#!requirement=CORE_VERSION>=20", body_output)
        self.assertIn("#!requirement=CORE_VERSION>=20", map_output)
        self.assertEqual(body_report, [])
        self.assertEqual(map_report, [])

    def test_jq_body_rewrite_uses_verified_conservative_core_requirement(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com response-body-json-jq '.data'
'''
        )

        self.assertIn("#!requirement=CORE_VERSION>=6008000", output)
        self.assertNotIn("#!requirement=CORE_VERSION>=20\n", output)
        self.assertEqual(report, [])

    def test_url_rewrite_reject_uses_official_placeholder(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/ads\.example\.com reject
'''
        )

        self.assertIn(r"^https:\/\/ads\.example\.com _ reject", output)
        self.assertEqual(report, [])

    def test_direct_disabled_enable_scripts_are_commented(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Script]
http-request ^https://off.example.com script-path=https://example.com/off.js, tag=Off, enable=false
http-response ^https://on.example.com script-path=https://example.com/on.js, tag=On, enable=true
"""
        )

        self.assertIn("#Off = type=http-request", output)
        self.assertIn("On = type=http-response", output)
        self.assertEqual(
            [item["kind"] for item in report],
            ["script-enable-direct-commented", "script-enable-direct-kept"],
        )

    @patch("convert_kelee_to_surge.NODE_LINK_CHECK_SHA256", hashlib.sha256(b"// node").hexdigest())
    @patch("convert_kelee_to_surge.fetch_script_source", new=lambda _: b"// node")
    def test_generic_script_drops_loon_only_image_url(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample
#!openUrl=https://example.com/loon-only-instructions

[Script]
generic script-path=https://kelee.one/Resource/JavaScript/NodeLinkCheck/NodeLinkCheck.js, timeout=10, tag=Panel, img-url=link.circle.system
"""
        )

        self.assertIn(
            "Panel = type=generic, "
            "script-path=https://kelee.one/Resource/JavaScript/NodeLinkCheck/NodeLinkCheck.js, timeout=10, "
            'argument="policy={{{Policy}}}"',
            output,
        )
        self.assertIn("#!arguments=Policy:PROXY", output)
        self.assertIn("#!desc=Checks the proxy chain for a Surge policy using Sub-Store node data.", output)
        self.assertNotIn("#!openUrl=", output)
        self.assertNotIn("img-url", output)
        self.assertEqual([item["kind"] for item in report], ["generic-script-adapted"])

    @patch("convert_kelee_to_surge.NODE_LINK_CHECK_SHA256", hashlib.sha256(b"// node").hexdigest())
    @patch("convert_kelee_to_surge.fetch_script_source", new=lambda _: b"// node")
    def test_generic_script_preserves_supported_properties_and_enable_toggle(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Panel=select, true, false, tag=Panel
Mode=select, compact, full, tag=Mode

[Script]
generic script-path=https://kelee.one/Resource/JavaScript/NodeLinkCheck/NodeLinkCheck.js, tag=Panel, enable={Panel}, argument={Mode}, script-update-interval=3600, debug=true
"""
        )

        self.assertIn(
            '{{{Panel}}}Panel = type=generic, '
            'script-path=https://kelee.one/Resource/JavaScript/NodeLinkCheck/NodeLinkCheck.js, '
            'script-update-interval=3600, debug=true, argument="policy={{{Policy}}}&{{{Mode}}}"',
            output,
        )
        self.assertIn("#!arguments=Panel,Mode:compact,Policy:PROXY", output)
        self.assertEqual(
            [item["kind"] for item in report],
            ["generic-script-adapted", "script-enable-toggle-emitted"],
        )

    def test_warp_generic_adds_a_linked_surge_panel(self) -> None:
        output, report = self.convert_lpx(
            """#!name=WARP
#!desc=Loon selected-node instructions

[Script]
generic script-path=https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js, timeout=10, tag=WARP INFO
"""
        )

        self.assertIn("#!desc=Displays WARP details for the current Surge route in an information panel.", output)
        self.assertIn("[Panel]", output)
        self.assertIn(
            'WARP INFO = title="WARP INFO", content="Refresh to query the current Surge route.", '
            "style=info, script-name=WARP INFO",
            output,
        )
        self.assertIn(
            "WARP INFO = type=generic, "
            "script-path=https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js, timeout=10",
            output,
        )
        self.assertEqual([item["kind"] for item in report], ["generic-script-adapted"])

    def test_unverified_generic_script_excludes_the_entire_module(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            input_path = root / "Unknown.lpx"
            output_root = root / "Surge"
            output_root.mkdir()
            input_path.write_text(
                """#!name=Unknown

[Rule]
DOMAIN,example.com,REJECT

[Script]
generic script-path=https://example.com/unknown.js, tag=Unknown
""",
                encoding="utf-8",
            )
            report: list[dict[str, str]] = []

            manifest = convert_file(input_path, output_root, report, {})

            self.assertIsNone(manifest)
            self.assertEqual(list(output_root.glob("*.sgmodule")), [])
            self.assertEqual([item["kind"] for item in report], ["module-excluded"])
            self.assertIn("https://example.com/unknown.js", report[0]["message"])

    def test_unverified_script_v2_excludes_the_entire_module(self) -> None:
        output, report = self.convert_lpx_result(
            r'''#!name=Sample

[Script]
response if ${url} ~= /^https:\/\/api\.example\.com\/v1/ && ${response.status} == 200 then script("https://example.com/a.js") with tag="Sample", requires_body=true
'''
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["module-excluded"])
        self.assertIn("single URL condition", report[0]["message"])
        self.assertIn("then script", report[0]["line"])

    def test_unknown_or_incomplete_script_properties_are_fatal_reports(self) -> None:
        output, report = self.convert_lpx_result(
            """#!name=Sample

[Script]
http-response ^https://example.com tag=MissingPath, future-option=true
"""
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-script"])
        self.assertIn("future-option", report[0]["message"])
        self.assertIn("script-path", report[0]["message"])

    def test_identical_duplicate_script_property_is_deduplicated_and_reported(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, timeout=300, timeout=300, tag=Sample
"""
        )

        self.assertIn("timeout=300", output)
        self.assertEqual(output.count("timeout=300"), 1)
        self.assertEqual([item["kind"] for item in report], ["script-property-corrected"])

    def test_conflicting_duplicate_script_property_is_a_fatal_report(self) -> None:
        output, report = self.convert_lpx_result(
            """#!name=Sample

[Script]
http-request ^https://example.com script-path=https://example.com/a.js, timeout=30, timeout=300, tag=Sample
"""
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-script"])
        self.assertIn("Conflicting duplicate", report[0]["message"])

    def test_enable_argument_shared_with_script_argument_keeps_boolean_default(self) -> None:
        output, report = self.convert_lpx(
            """#!name=Sample

[Argument]
Feature=switch, false, true, tag=Feature

[Script]
http-request ^https://feature.example.com script-path=https://example.com/feature.js, tag=Feature, enable={Feature}
http-response ^https://main.example.com script-path=https://example.com/main.js, tag=Main, argument=[{Feature}]
"""
        )

        self.assertIn("#Feature = type=http-request", output)
        self.assertIn("Main = type=http-response", output)
        self.assertIn('argument="[{{{Feature}}}]"', output)
        self.assertIn("#!arguments=Feature:false", output)
        self.assertEqual([item["kind"] for item in report], ["script-enable-shared-commented"])

    def test_rewrite_v2_redirect_preserves_arguments_and_url_captures(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Telegram Redirect

[Argument]
app=select, "tg", "sg", tag=Client

[Rewrite]
request if ${url} ~= /^https:\/\/t\.me\/([A-Za-z0-9_-]+)\/?$/ as item then redirect(307, "${app}://resolve?domain=${item.1}")

[MitM]
hostname=t.me
'''
        )

        self.assertIn("#!arguments=app:tg", output)
        self.assertIn(
            r"^https:\/\/t\.me\/([A-Za-z0-9_-]+)\/?$ {{{app}}}://resolve?domain=$1 307",
            output,
        )
        self.assertIn("hostname = %APPEND% t.me", output)
        self.assertEqual(report, [])

    def test_rewrite_v2_header_arrays_preserve_set_and_action_order(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/api\.example\.com/ then request.header.set(["X-A", "X-B"], ["one", "two words"]) | request.header.del("Cookie")
'''
        )

        expected_lines = [
            r"http-request ^https:\/\/api\.example\.com header-del X-A",
            r"http-request ^https:\/\/api\.example\.com header-add X-A one",
            r"http-request ^https:\/\/api\.example\.com header-del X-B",
            r"http-request ^https:\/\/api\.example\.com header-add X-B 'two words'",
            r"http-request ^https:\/\/api\.example\.com header-del Cookie",
        ]
        positions = [output.index(line) for line in expected_lines]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(report, [])

    def test_rewrite_v2_body_and_json_actions_use_native_body_rewrite(self) -> None:
        body_output, body_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com/ then response.body.replace(/"state":(false|0)/, "\"state\":true")
'''
        )
        self.assertIn(
            'http-response ^https:\\/\\/api\\.example\\.com \'(?-ims)"state":(false|0)\' \'"state":true\'',
            body_output,
        )
        self.assertEqual(body_report, [])

        json_output, json_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com/ then response.json.add(["data.a", "data.b"], [1, true]) | response.json.delete(["data.ads", "data.tracking"])
'''
        )
        self.assertIn("'setpath([\"data\",\"a\"]; 1)'", json_output)
        self.assertIn("'setpath([\"data\",\"b\"]; true)'", json_output)
        self.assertIn("'delpaths([[\"data\",\"ads\"],[\"data\",\"tracking\"]])'", json_output)
        self.assertEqual(json_report, [])

    def test_rewrite_v2_mock_raw_string_keeps_pipes_and_commas(self) -> None:
        body = '{"code":0,"message":"a|b,c"}'
        encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com\/mock$/ then response.body.mock("json", `{"code":0,"message":"a|b,c"}`, 201)
'''
        )

        self.assertIn(
            f'data-type=base64 data="{encoded}" status-code=201 header="Content-Type:application/json"',
            output,
        )
        self.assertEqual(report, [])

    def test_rewrite_v2_response_mock_accepts_surge_status_upper_bound(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com\/mock$/ then response.body.mock("text", "custom", 999)
'''
        )

        self.assertIn("status-code=999", output)
        self.assertEqual(report, [])

    def test_rewrite_v2_regex_flags_exclude_the_whole_module(self) -> None:
        output, report = self.convert_lpx_result(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/api\.example\.com\/ads/m then reject_dict(200)
'''
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["module-excluded"])
        self.assertIn("no verified Surge equivalent", report[0]["message"])
        self.assertIn("/m", report[0]["message"])

    def test_rewrite_v2_response_mock_rejects_status_above_surge_range(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com\/mock$/ then response.body.mock("text", "custom", 1000)
'''
        )

        self.assertNotIn("[Map Local]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("between 200 and 999", report[0]["message"])

    def test_rewrite_v2_complex_conditions_are_reported_instead_of_flattened(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
response if ${url} ~= /^https:\/\/api\.example\.com/ && ${response.status} == 200 then response.header.set("X-Test", "true")
'''
        )

        self.assertNotIn("[Header Rewrite]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("single URL condition", report[0]["message"])

    def test_rewrite_v2_reject_actions_keep_status_body_and_content_type(self) -> None:
        text_output, text_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} == "https://api.example.com/blocked" then reject(451, "Unavailable for legal reasons")
'''
        )
        encoded = base64.b64encode(b"Unavailable for legal reasons").decode("ascii")
        self.assertIn(
            f'^https://api\\.example\\.com/blocked$ data-type=base64 data="{encoded}" status-code=451 '
            'header="Content-Type:text/plain"',
            text_output,
        )
        self.assertEqual(text_report, [])

        json_output, json_report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/api\.example\.com\/ads/ then reject_dict(204) | reject_array(200)
'''
        )
        self.assertNotIn("[Map Local]", json_output)
        self.assertEqual([item["kind"] for item in json_report], ["unsupported-rewrite"])
        self.assertIn("Multiple terminal", json_report[0]["message"])

    def test_rewrite_v2_map_local_status_below_200_is_rejected(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/api\.example\.com\/ads/ then reject_dict(199)
'''
        )

        self.assertNotIn("[Map Local]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("200-999", report[0]["message"])

    def test_legacy_map_local_status_below_200_is_rejected(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com mock-response-body data-type=text data="" status-code=199
'''
        )

        self.assertNotIn("[Map Local]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])

    def test_rewrite_v2_parser_rejects_unescaped_string_quotes(self) -> None:
        with self.assertRaisesRegex(RewriteV2Error, "Unescaped double quote"):
            parse_rewrite_v2_line(
                r'request if ${url} ~= /example/ then request.header.set("X-Test", "one" "two")'
            )

    def test_rewrite_v2_capture_name_cannot_shadow_plugin_argument(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Argument]
item=select, "tg", "sg", tag=Client

[Rewrite]
request if ${url} ~= /^https:\/\/t\.me\/(.+)$/ as item then redirect(307, "${item}://resolve?domain=${item.1}")
'''
        )

        self.assertNotIn("[URL Rewrite]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("conflicts with a declared plugin argument", report[0]["message"])

    def test_rewrite_v2_url_capture_index_must_exist(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/t\.me\/(.+)$/ as item then redirect(307, "tg://resolve?domain=${item.2}")
'''
        )

        self.assertNotIn("[URL Rewrite]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("has 1 group", report[0]["message"])

    def test_rewrite_v2_url_action_rejects_legacy_dollar_capture_syntax(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
request if ${url} ~= /^https:\/\/old\.example\/(.+)$/ as item then url.replace("https://new.example/$1")
'''
        )

        self.assertNotIn("[URL Rewrite]", output)
        self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
        self.assertIn("uses $n syntax", report[0]["message"])

    def test_empty_legacy_jq_is_skipped_and_reported(self) -> None:
        output, report = self.convert_lpx_result(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com response-body-json-jq ''
'''
        )

        self.assertIsNone(output)
        self.assertEqual([item["kind"] for item in report], ["rewrite-empty-skipped", "module-excluded"])

    def test_mislabeled_json_delete_jq_is_preserved_as_one_expression(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com response-body-json-del 'del(.data[] | select(.type == "guide"))'
'''
        )

        self.assertIn(
            'http-response-jq ^https:\\/\\/api\\.example\\.com \'del(.data[] | select(.type == "guide"))\'',
            output,
        )
        self.assertEqual([item["kind"] for item in report], ["rewrite-action-corrected"])

    def test_invalid_legacy_json_paths_report_the_source_line(self) -> None:
        for prefix in ("", "http-response "):
            for action, payload in (
                ("response-body-json-del", "data.ads data. isitor_page_login_config"),
                ("response-body-json-replace", "data.ads false data. false"),
            ):
                with self.subTest(prefix=prefix, action=action):
                    line = f"{prefix}^https://example.com {action} {payload}"
                    output, report = self.convert_lpx(f"#!name=Sample\n[Rewrite]\n{line}\n")
                    self.assertNotIn("[Body Rewrite]", output)
                    self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
                    self.assertIn("JSON key path", report[0]["message"])
                    self.assertEqual(report[0]["file"], "Sample.lpx")
                    self.assertEqual(report[0]["line"], line)

    def test_incomplete_legacy_json_arguments_are_fatal_reports(self) -> None:
        for prefix in ("", "http-response "):
            for suffix in (
                "response-body-json-del",
                "response-body-json-replace",
                "response-body-json-replace data.ads",
                "response-body-json-replace data.ads false data.banner",
            ):
                with self.subTest(prefix=prefix, suffix=suffix):
                    line = f"{prefix}^https://example.com {suffix}"
                    output, report = self.convert_lpx(f"#!name=Sample\n[Rewrite]\n{line}\n")
                    self.assertNotIn("[Body Rewrite]", output)
                    self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
                    self.assertEqual(report[0]["line"], line)

    def test_invalid_v2_json_paths_do_not_emit_partial_actions(self) -> None:
        for phase in ("request", "response"):
            for action in (
                'json.delete("data.")',
                'json.delete("")',
                'json.delete(["data.ads", "data."])',
                'json.add(["data.ads", "data..banner"], [false, false])',
                'json.replace(["data.ads", "data[0"], [false, false])',
            ):
                with self.subTest(phase=phase, action=action):
                    line = f'{phase} if ${{url}} == "https://example.com" then {phase}.{action}'
                    output, report = self.convert_lpx(f"#!name=Sample\n[Rewrite]\n{line}\n")
                    self.assertNotIn("[Body Rewrite]", output)
                    self.assertEqual([item["kind"] for item in report], ["unsupported-rewrite"])
                    self.assertIn("JSON key path", report[0]["message"])
                    self.assertEqual(report[0]["line"], line)

    def test_json_path_failure_preserves_all_published_files(self) -> None:
        lines = (
            "^https://example.com response-body-json-del data. isitor_page_login_config",
            "http-response ^https://example.com response-body-json-replace data.ads false data.",
            'response if ${url} == "https://example.com" then response.json.delete("data.")',
        )
        for line in lines:
            with self.subTest(line=line), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                loon, surge = root / "Loon", root / "Surge"
                loon.mkdir()
                surge.mkdir()
                before = {
                    "sentinel.sgmodule": b"existing\n",
                    "modules.index.json": b"[]\n",
                    "convert-report.json": b"{}\n",
                }
                for name, data in before.items():
                    (surge / name).write_bytes(data)
                (loon / "Sample.lpx").write_text(f"#!name=Sample\n[Rewrite]\n{line}\n", encoding="utf-8")
                previous_cwd = Path.cwd()
                try:
                    os.chdir(root)
                    with self.assertRaisesRegex(RuntimeError, "Conversion stopped"):
                        convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
                finally:
                    os.chdir(previous_cwd)
                self.assertEqual({path.name: path.read_bytes() for path in surge.iterdir()}, before)

    def test_known_invalid_jq_binding_is_grouped(self) -> None:
        output, report = self.convert_lpx(
            r'''#!name=Sample

[Rewrite]
^https:\/\/api\.example\.com response-body-json-jq 'def namesToRemove:["A"];def clean:if type=="object"then with_entries(select(.value|(type=="object"and .name as $name|$name|IN(namesToRemove[])|not)))else .end;clean'
'''
        )

        self.assertIn(
            'type=="object" and (.name as $name|$name|IN(namesToRemove[])|not)',
            output,
        )
        self.assertEqual([item["kind"] for item in report], ["jq-expression-corrected"])

    def test_full_conversion_stops_before_replacing_output_on_fatal_warning(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            loon = root / "Loon"
            surge = root / "Surge"
            loon.mkdir()
            surge.mkdir()
            (surge / "sentinel.sgmodule").write_text("existing", encoding="utf-8")
            (loon / "Sample.lpx").write_text(
                r'''#!name=Sample

[Rewrite]
request if ${request.method} == "POST" then reject_dict(200)
''',
                encoding="utf-8",
            )

            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                with self.assertRaisesRegex(RuntimeError, "Conversion stopped"):
                    convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
            finally:
                os.chdir(previous_cwd)

            self.assertEqual((surge / "sentinel.sgmodule").read_text(encoding="utf-8"), "existing")
            self.assertFalse((surge / "Sample.sgmodule").exists())

    def test_full_conversion_accounts_for_excluded_modules(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            loon = root / "Loon"
            loon.mkdir()
            (loon / "Regular.lpx").write_text(
                """#!name=Regular

[Rule]
DOMAIN,ads.example.com,REJECT
""",
                encoding="utf-8",
            )
            (loon / "Unknown.lpx").write_text(
                """#!name=Unknown

[Script]
generic script-path=https://example.com/unknown.js, tag=Unknown
""",
                encoding="utf-8",
            )
            (loon / "UnsupportedPolicy.lpx").write_text(
                """#!name=Unsupported Policy

[Rule]
DOMAIN,proxy.example.com,UNMAPPED-GROUP
""",
                encoding="utf-8",
            )

            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
                summary = validate_surge_modules("Loon", "Surge", "Surge/convert-report.json")
            finally:
                os.chdir(previous_cwd)

            report = json.loads((root / "Surge" / "convert-report.json").read_text(encoding="utf-8"))
            manifest = json.loads((root / "Surge" / "modules.index.json").read_text(encoding="utf-8"))
            self.assertEqual(report["total"], 3)
            self.assertEqual(report["converted"], 1)
            self.assertEqual(report["excluded"], 2)
            self.assertEqual(
                [item["kind"] for item in report["items"]],
                ["module-excluded", "module-excluded"],
            )
            self.assertEqual([item["source"] for item in manifest], ["Regular.lpx"])
            self.assertEqual(summary["modules"], 1)

    def test_full_conversion_continues_when_v2_regex_flags_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            loon = root / "Loon"
            loon.mkdir()
            (loon / "Regular.lpx").write_text(
                """#!name=Regular

[Rule]
DOMAIN,ads.example.com,REJECT
""",
                encoding="utf-8",
            )
            (loon / "Flagged.lpx").write_text(
                r'''#!name=Flagged

[Rewrite]
request if ${url} ~= /^https:\/\/api\.example\.com\/ads/m then reject_dict(200)
''',
                encoding="utf-8",
            )

            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
                summary = validate_surge_modules("Loon", "Surge", "Surge/convert-report.json")
            finally:
                os.chdir(previous_cwd)

            report = json.loads((root / "Surge" / "convert-report.json").read_text(encoding="utf-8"))
            manifest = json.loads((root / "Surge" / "modules.index.json").read_text(encoding="utf-8"))
            self.assertEqual(report["total"], 2)
            self.assertEqual(report["converted"], 1)
            self.assertEqual(report["excluded"], 1)
            self.assertEqual([item["kind"] for item in report["items"]], ["module-excluded"])
            self.assertEqual([item["source"] for item in manifest], ["Regular.lpx"])
            self.assertEqual(summary["modules"], 1)

    def test_full_conversion_continues_when_script_v2_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            loon = root / "Loon"
            loon.mkdir()
            (loon / "Regular.lpx").write_text(
                """#!name=Regular

[Rule]
DOMAIN,ads.example.com,REJECT
""",
                encoding="utf-8",
            )
            (loon / "ScriptV2.lpx").write_text(
                r'''#!name=Script V2

[Script]
network-changed then script("https://example.com/a.js") with tag="Sample"
''',
                encoding="utf-8",
            )

            previous_cwd = Path.cwd()
            try:
                os.chdir(root)
                convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
                summary = validate_surge_modules("Loon", "Surge", "Surge/convert-report.json")
            finally:
                os.chdir(previous_cwd)

            report = json.loads((root / "Surge" / "convert-report.json").read_text(encoding="utf-8"))
            manifest = json.loads((root / "Surge" / "modules.index.json").read_text(encoding="utf-8"))
            self.assertEqual(report["total"], 2)
            self.assertEqual(report["converted"], 1)
            self.assertEqual(report["excluded"], 1)
            self.assertEqual([item["kind"] for item in report["items"]], ["module-excluded"])
            self.assertEqual([item["source"] for item in manifest], ["Regular.lpx"])
            self.assertEqual(summary["modules"], 1)


class ValidateRuleLineTest(unittest.TestCase):
    def validate(self, line: str) -> list[str]:
        errors: list[str] = []
        validate_section_line("Sample.sgmodule", 1, "Rule", line, errors)
        return errors

    def test_rule_markers_accept_module_policies(self) -> None:
        self.assertEqual(self.validate("DOMAIN,direct.example.com,DIRECT,extended-matching"), [])
        self.assertEqual(
            self.validate("DOMAIN,ads.example.com,REJECT,extended-matching,pre-matching"),
            [],
        )
        self.assertEqual(self.validate("IP-CIDR,192.0.2.0/24,REJECT,no-resolve,pre-matching"), [])
        self.assertEqual(self.validate("IP-CIDR,192.0.2.0/24,REJECT"), [])
        self.assertEqual(self.validate("DOMAIN,x.example,REJECT-DROP,extended-matching"), [])

    def test_rule_markers_reject_unsafe_combinations(self) -> None:
        self.assertTrue(any("module Rule policy" in item for item in self.validate("DOMAIN,x.example,PROXY")))
        self.assertTrue(
            any("module Rule policy" in item for item in self.validate("DOMAIN,x.example,REJECT-UNKNOWN"))
        )
        self.assertTrue(any("extended-matching" in item for item in self.validate("DOMAIN,x.example,DIRECT")))
        self.assertTrue(
            any(
                "non-REJECT" in item
                for item in self.validate("DOMAIN,x.example,DIRECT,extended-matching,pre-matching")
            )
        )

    def test_unknown_rule_type_is_rejected(self) -> None:
        self.assertTrue(any("unsupported Rule type" in item for item in self.validate("LOON-ONLY,value,REJECT")))

    def test_unknown_rule_option_is_rejected(self) -> None:
        self.assertTrue(
            any(
                "unsupported DOMAIN Rule option" in item
                for item in self.validate(
                    "DOMAIN,ads.example.com,REJECT,extended-matching,pre-matching,loon-only-option"
                )
            )
        )

    def test_unknown_nested_logical_matcher_is_rejected(self) -> None:
        self.assertTrue(
            any(
                "unsupported logical Rule matcher type" in item
                for item in self.validate("AND,((LOON-ONLY,value),(PROTOCOL,TCP)),REJECT")
            )
        )


class ValidateUrlRewriteLineTest(unittest.TestCase):
    def validate(self, line: str) -> list[str]:
        errors: list[str] = []
        validate_section_line("Sample.sgmodule", 1, "URL Rewrite", line, errors)
        return errors

    def test_reject_requires_underscore_replacement(self) -> None:
        self.assertEqual(self.validate(r"^https://ads\.example\.com _ reject"), [])
        self.assertTrue(any("must be _" in item for item in self.validate(r"^https://ads\.example\.com - reject")))


class ValidateMapLocalLineTest(unittest.TestCase):
    def validate(self, line: str) -> list[str]:
        errors: list[str] = []
        validate_section_line("Sample.sgmodule", 1, "Map Local", line, errors)
        return errors

    def test_status_code_must_be_in_surge_map_local_range(self) -> None:
        self.assertEqual(self.validate('^https://example.com data-type=text data="" status-code=204'), [])
        self.assertEqual(self.validate('^https://example.com data-type=text data="" status-code=999'), [])
        self.assertTrue(
            any(
                "status-code" in item
                for item in self.validate('^https://example.com data-type=text data="" status-code=199')
            )
        )
        self.assertTrue(
            any(
                "status-code" in item
                for item in self.validate('^https://example.com data-type=text data="" status-code=1000')
            )
        )


class ValidateModuleArgumentsTest(unittest.TestCase):
    def validate(self, text: str) -> tuple[set[str], list[str]]:
        errors: list[str] = []
        arguments = module_arguments(text, "Sample.sgmodule", errors)
        return arguments, errors

    def test_current_surge_table_syntax_is_accepted(self) -> None:
        arguments, errors = self.validate("#!arguments=Mode:compact,Capture:#,Run\n")

        self.assertEqual(arguments, {"Mode", "Capture", "Run"})
        self.assertEqual(errors, [])

    def test_quoted_default_with_comma_is_accepted(self) -> None:
        arguments, errors = self.validate('#!arguments=Value:"one,two",Mode:compact\n')

        self.assertEqual(arguments, {"Value", "Mode"})
        self.assertEqual(errors, [])

    def test_quoted_default_ending_in_backslash_is_split_correctly(self) -> None:
        arguments, errors = self.validate('#!arguments=Value:"one,folder\\\\",Mode:compact\n')

        self.assertEqual(arguments, {"Value", "Mode"})
        self.assertEqual(errors, [])

    def test_legacy_query_string_syntax_is_rejected(self) -> None:
        _, errors = self.validate("#!arguments=Mode=compact&Capture=%23\n")

        self.assertTrue(any("invalid module argument name" in item for item in errors))


class ValidateScriptLineTest(unittest.TestCase):
    def validate(self, line: str) -> list[str]:
        errors: list[str] = []
        validate_section_line("Sample.sgmodule", 1, "Script", line, errors)
        return errors

    def test_script_shape_accepts_supported_properties(self) -> None:
        self.assertEqual(
            self.validate(
                "Filter = type=http-response, pattern=^https://example.com, "
                "script-path=https://example.com/filter.js, requires-body=true"
            ),
            [],
        )
        self.assertEqual(
            self.validate(
                'Job = type=cron, cronexp="0 1 * * *", script-path=https://example.com/job.js, timeout=10'
            ),
            [],
        )
        self.assertEqual(
            self.validate(
                "Panel = type=generic, "
                "script-path=https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js"
            ),
            [],
        )
        self.assertEqual(
            self.validate(
                "Panel = type=generic, "
                "script-path=https://kelee.one/Resource/JavaScript/NodeLinkCheck/NodeLinkCheck.js"
            ),
            [],
        )

    def test_script_shape_rejects_loon_only_or_missing_properties(self) -> None:
        self.assertTrue(
            any(
                "img-url" in item
                for item in self.validate(
                    "Panel = type=generic, script-path=https://example.com/panel.js, img-url=link.circle.system"
                )
            )
        )
        self.assertTrue(
            any("missing pattern" in item for item in self.validate("Filter = type=http-response, script-path=x.js"))
        )
        self.assertTrue(
            any(
                "not verified" in item
                for item in self.validate("Panel = type=generic, script-path=https://example.com/panel.js")
            )
        )

    def test_script_shape_rejects_invalid_boolean_or_engine_values(self) -> None:
        errors = self.validate(
            "Filter = type=http-response, pattern=^https://example.com, script-path=x.js, "
            "debug=yes, engine=node"
        )
        self.assertTrue(any("debug" in item for item in errors))
        self.assertTrue(any("engine" in item for item in errors))


class ValidatePanelLineTest(unittest.TestCase):
    def validate(self, line: str) -> list[str]:
        errors: list[str] = []
        validate_section_line("Sample.sgmodule", 1, "Panel", line, errors)
        return errors

    def test_panel_shape_requires_dynamic_panel_fields(self) -> None:
        self.assertEqual(
            self.validate(
                'WARP INFO = title="WARP INFO", content="Refresh", style=info, script-name=WARP INFO'
            ),
            [],
        )
        self.assertTrue(any("missing Panel" in item for item in self.validate('WARP = title="WARP"')))


if __name__ == "__main__":
    unittest.main()
