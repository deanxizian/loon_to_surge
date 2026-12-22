"""Offline, advisory checks on the actual URL matchers emitted in Surge modules."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
import ipaddress
import json
from pathlib import Path
import re
from re import _constants as C, _parser as P
import sys
from typing import Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))

from convert_kelee_to_surge import parse_properties, unquote_property_value  # noqa: E402
from surge_syntax import tokenize_surge_line  # noqa: E402
from validate_surge_modules import (  # noqa: E402
    RoutingRule, effective_section_line, parse_sections, routing_signature,
)


# Only expand small, finite authorities. Never run an upstream regular expression.
MAX_HOSTS = 64
URL_SECTIONS = {"Rule", "URL Rewrite", "Map Local", "Header Rewrite", "Body Rewrite", "Script"}
DESCRIPTIONS = {
    "mitm-uncovered": "No matching inclusion in this module's MITM list. Check the effective profile.",
    "mitm-unresolved": "Cannot enumerate this HTTPS authority. Check the hostname list manually.",
    "regex-first-query-key": "A literal query key immediately follows '?'. Check reordered parameters.",
    "regex-path-end": "A literal path ends with '$'. Check requests with additional query parameters.",
    "regex-http-typo": "http? matches htt or http. Check whether https? was intended.",
}


def expand_authority(items) -> list[str]:
    values = [""]
    for op, arg in items:
        if op == C.LITERAL:
            choices = [chr(arg)]
        elif op == C.SUBPATTERN:
            choices = expand_authority(arg[-1])
        elif op == C.BRANCH:
            choices = [v for branch in arg[1] for v in expand_authority(branch)]
        elif op == C.IN and arg == [(C.CATEGORY, C.CATEGORY_DIGIT)]:
            choices = list("0123456789")
        elif op == C.IN and all(kind == C.LITERAL for kind, _ in arg):
            choices = [chr(n) for _, n in arg]
        elif op == C.MAX_REPEAT and arg[:2] == (0, 1):
            choices = ["", *expand_authority(arg[2])]
        else:
            raise ValueError("dynamic authority")
        if len(choices) * len(values) > MAX_HOSTS:
            raise ValueError("too many host variants")
        values = [prefix + suffix for prefix in values for suffix in choices]
    return values


def targets(authority: str) -> list[str]:
    if len(authority) > 512 or "{{{" in authority:
        return []
    try:
        hosts = expand_authority(P.parse(authority, 0))
    except (ValueError, re.error, OverflowError, RecursionError):
        return []
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*(?::\d{1,5})?", h) for h in hosts):
        return []
    return sorted(set(h.lower().removesuffix(":443") for h in hosts))


def covered(target: str, entries: list[str]) -> bool:
    host, _, port = target.partition(":")
    for entry in entries:
        name, _, rule_port = entry.lower().removeprefix("-").partition(":")
        if (rule_port or "443") not in ("0", port or "443"):
            continue
        if name == "<ip-address>":
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
        elif name == "<simple-hostname>":
            if "." in host:
                continue
        elif not fnmatchcase(host, name):
            continue
        return not entry.startswith("-")
    return False


def rule_patterns(rule: RoutingRule) -> Iterator[str]:
    if isinstance(rule.value, tuple):
        for child in rule.value:
            yield from rule_patterns(child)
    elif rule.kind == "URL-REGEX":
        yield unquote_property_value(rule.value)


def url_patterns(section: str, line: str) -> Iterator[str]:
    if section == "Rule":
        yield from rule_patterns(routing_signature(line))
    elif section == "Script":
        props = parse_properties(line.partition("=")[2])
        if props.get("type") in ("http-request", "http-response") and "pattern" in props:
            yield unquote_property_value(props["pattern"])
    else:
        tokens = tokenize_surge_line(line)
        yield tokens[int(section in ("Header Rewrite", "Body Rewrite"))]


def inspect_pattern(pattern: str, entries: list[str]) -> Iterator[tuple[str, str]]:
    # Only normalize the URL prefix. A capturing group may end partway
    # through the matcher, e.g. (URL-prefix)(redirect-target)(suffix).
    url = pattern.replace(r"\/", "/").replace(r"\:", ":")
    url = re.sub(r"^(?:\^|\\A|\(\?i\)|\(\?i?:|\()+", "", url)
    scheme, sep, rest = url.partition("://")
    scheme = scheme.rstrip(")").lower()
    if not sep or scheme not in {"http", "https", "https?", "http?"}:
        if re.search(r"https|http\(\??:?s", url, re.I):
            yield "mitm-unresolved", "unrecognized HTTPS prefix"
        return
    authority, slash, path = rest.lstrip(")").partition("/")
    if not slash:
        # Remove closing delimiters belonging to the outer URL groups,
        # preserving balanced alternatives inside the authority.
        extra = authority.count(")") - authority.count("(")
        if extra > 0 and authority.endswith(")" * extra):
            authority = authority[:-extra]
        authority = authority.removesuffix("$")
    if scheme == "http?":
        yield "regex-http-typo", "http?"
    if scheme in ("https", "https?"):
        hosts = targets(authority)
        if not hosts:
            yield "mitm-unresolved", authority[:160]
        for host in hosts:
            if not covered(host, entries):
                yield "mitm-uncovered", host

    # Restrict hints to simple paths, not alternatives, optional suffixes
    # or expressions that already tolerate varying parameters.
    literal = r"[\w./~-]+"
    path = path.replace(r"\.", ".")
    first_key = re.match(literal + r"\\\?([\w.-]+)=", path)
    if first_key:
        yield "regex-first-query-key", first_key[1]
    elif re.fullmatch(literal + r"\$\)*", path):
        yield "regex-path-end", "/" + path.split("$")[0]


def audit_module(text: str, module: str) -> list[dict]:
    errors: list[str] = []
    _, sections = parse_sections(text, module, errors)
    if errors:
        raise ValueError("\n".join(errors))
    entries = []
    for _, line in sections.get("MITM", []):
        key, _, raw = line.partition("=")
        if key.strip().lower() == "hostname":
            entries.extend(item.strip() for item in raw.strip().removeprefix("%APPEND%").split(","))

    findings = defaultdict(set)
    for section, rows in sections.items():
        if section not in URL_SECTIONS:
            continue
        for line_no, raw in rows:
            line = effective_section_line(section, raw)
            if not line:
                continue
            for pattern in url_patterns(section, line):
                for issue in inspect_pattern(pattern, entries):
                    findings[issue].add(line_no)
    return [{"module": module, "kind": kind, "detail": detail, "lines": sorted(lines)}
            for (kind, detail), lines in sorted(findings.items())]


def audit_modules(surge_dir: Path) -> dict:
    files = sorted(surge_dir.glob("*.sgmodule"))
    if not files:
        raise ValueError("surge-dir must contain generated .sgmodule files")
    findings = [item for path in files for item in audit_module(path.read_text(encoding="utf-8"), path.name)]
    counts = Counter(item["kind"] for item in findings)
    return {
        "modules": len(files),
        "modules_with_hints": len({item["module"] for item in findings}),
        "summary": {key: counts[key] for key in DESCRIPTIONS},
        "descriptions": DESCRIPTIONS,
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--surge-dir", type=Path, default=Path("Surge"))
    parser.add_argument("--report-path", type=Path, default=Path(".tmp/module-rule-audit.json"))
    args = parser.parse_args()
    report = audit_modules(args.surge_dir)
    args.report_path.parent.mkdir(parents=True, exist_ok=True)
    args.report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("### Module URL checks (advisory)")
    print(f"{report['modules']} modules checked, {report['modules_with_hints']} with hints. See module-rule-audit.")
    for kind, count in report["summary"].items():
        print(f"- {kind}: {count}")


if __name__ == "__main__":
    main()
