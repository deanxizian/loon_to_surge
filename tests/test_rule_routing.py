"""Publication regressions for ordered reject rules, DNS resolution and proxy bindings."""
from __future__ import annotations

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from convert_kelee_to_surge import convert_kelee_to_surge
from validate_surge_modules import SurgeValidationError, validate_surge_modules


class RuleRoutingTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.loon = self.root / "Loon"
        self.loon.mkdir()
        self.surge = self.root / "Surge"
        self.report = self.surge / "convert-report.json"
        self.module = self.surge / "Routing.sgmodule"

    def publish(self, content):
        (self.loon / "Routing.lpx").write_text("#!name=Routing\n" + content, encoding="utf-8")
        with contextlib.chdir(self.root), contextlib.redirect_stdout(io.StringIO()):
            convert_kelee_to_surge("Loon", "Surge", "Surge/convert-report.json")
        return self.module.read_text(encoding="utf-8")

    def assert_invalid_change(self, original, before, after, reason):
        self.assertIn(before, original)
        self.module.write_text(original.replace(before, after, 1), encoding="utf-8")
        with self.assertRaisesRegex(SurgeValidationError, reason):
            validate_surge_modules(str(self.loon), str(self.surge), str(self.report))

    def test_five_advertiser_exceptions_remain_ahead_of_their_parent_domains(self):
        exceptions = {
            "mob.com": ["init.sms.mob.com", "sdkapi.sms.mob.com", "code.sms.mob.com"],
            "jiguang.cn": ["smartop-sdkapi.jiguang.cn", "sdk.verification.jiguang.cn"],
        }
        source = []
        for parent, hosts in exceptions.items():
            source.extend(f"DOMAIN,{host},DIRECT" for host in hosts)
            source.append(f"DOMAIN-SUFFIX,{parent},REJECT")
        text = self.publish("[Rule]\n" + "\n".join(source))
        self.assertEqual(text.split("[Rule]\n")[1].splitlines(), [rule + ",extended-matching" for rule in source])
        parent_rule = "DOMAIN-SUFFIX,mob.com,REJECT,extended-matching"
        self.assert_invalid_change(text, parent_rule, parent_rule + ",pre-matching", "DNS flags")
        first, second = (line + ",extended-matching" for line in source[:2])
        self.assert_invalid_change(text, first + "\n" + second, second + "\n" + first, "Rule order")

    def test_dns_resolution_and_explicit_pre_matching_in_logical_rules(self):
        text = self.publish(
            "[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT\n"
            "OR,((IPASN,13335,no-resolve),(IP-CIDR6,2001:db8::/32)),REJECT-DROP,PRE-MATCHING\n"
            "AND,((DOMAIN,example.com,pre-matching),(PROTOCOL,QUIC)),REJECT,pre-matching\n"
        )
        self.assertIn("IP-CIDR,192.0.2.0/24,DIRECT\n", text)
        self.assertIn("OR,((IP-ASN,13335,no-resolve),(IP-CIDR6,2001:db8::/32)),REJECT-DROP,pre-matching\n", text)
        self.assertIn("AND,((DOMAIN,example.com,extended-matching),(PROTOCOL,QUIC)),REJECT\n", text)
        for before, after in [
            ("192.0.2.0/24,DIRECT", "192.0.2.0/24,DIRECT,no-resolve"),
            ("13335,no-resolve", "13335"),
            ("2001:db8::/32)", "2001:db8::/32,no-resolve)"),
            ("REJECT-DROP,pre-matching", "REJECT-DROP"),
        ]:
            with self.subTest(after=after):
                self.assert_invalid_change(text, before, after, "DNS flags")

    def test_proxy_rules_share_a_separate_module_argument(self):
        text = self.publish(
            "[Argument]\nProxyPolicy=input,other\n"
            "[Rule]\nDOMAIN,one.example,proxy\nOR,((DOMAIN,two.example)),PROXY\n"
            "[Script]\nhttp-request ^https://example.com script-path=https://example.com/a.js, "
            "tag=Sample, argument={ProxyPolicy}\n"
        )
        self.assertIn("#!arguments=ProxyPolicy:other,ProxyPolicy2:PROXY\n", text)
        self.assertIn('argument="{{{ProxyPolicy}}}"', text)
        binding = '"{{{ProxyPolicy2}}}"'
        self.assertEqual(text.count(binding), 2)
        self.assertIn('#!requirement=CORE_VERSION>=6008000\n', text)
        for wrong in ("DIRECT", '"{{{ProxyPolicy}}}"', "{{{ProxyPolicy2}}}"):
            self.assert_invalid_change(text, binding, wrong, "policy")
        for invalid in ("DIRECT", "'PROXY'"):
            self.assert_invalid_change(text, "ProxyPolicy2:PROXY", "ProxyPolicy2:" + invalid, "default PROXY")

    def test_injected_policy_does_not_capture_an_undeclared_script_argument(self):
        with self.assertRaisesRegex(SurgeValidationError, "undeclared module arguments"):
            self.publish(
                "[Rule]\nDOMAIN,one.example,PROXY\n"
                "[Script]\nhttp-request ^https://example.com script-path=https://example.com/a.js, "
                "tag=Sample, argument={ProxyPolicy}\n"
            )
