from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import re
import shutil
import tempfile
import urllib.request
from collections import Counter, OrderedDict
from collections.abc import Callable
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from kelee_resources import (
        HUB_JS, LEGACY_JS, check_download_url, checked_script_text, download_script, has_local_link,
        open_resource, safe_metadata_value, script_locations,
    )
    from jq_program import JQProgramError, compact_jq_program
    from regex_overlap import patterns_may_overlap
    from surge_syntax import SCRIPT_REQUIREMENT, map_local_has_local_link, map_local_options, map_local_url, tokenize_surge_line
    from host_mapping import UnverifiedHost, check_host_set, parse_host
except ModuleNotFoundError:
    from scripts.kelee_resources import (
        HUB_JS, LEGACY_JS, check_download_url, checked_script_text, download_script, has_local_link,
        open_resource, safe_metadata_value, script_locations,
    )
    from scripts.jq_program import JQProgramError, compact_jq_program
    from scripts.regex_overlap import patterns_may_overlap
    from scripts.surge_syntax import SCRIPT_REQUIREMENT, map_local_has_local_link, map_local_options, map_local_url, tokenize_surge_line
    from scripts.host_mapping import UnverifiedHost, check_host_set, parse_host

try:
    from stable_output import conversion_paths, file_contents_match, json_payload_matches, previous_timestamp, publish_tree, tree_contents_match
except ModuleNotFoundError:
    from scripts.stable_output import conversion_paths, file_contents_match, json_payload_matches, previous_timestamp, publish_tree, tree_contents_match

try:
    from source_repairs import apply_reviewed_source_repairs
except ModuleNotFoundError:
    from scripts.source_repairs import apply_reviewed_source_repairs

try:
    from source_quality import inspect_source_quality
except ModuleNotFoundError:
    from scripts.source_quality import inspect_source_quality

try:
    from script_v2_compat import (
        plan_script_v2, verify_script_v2_source, build_script_v2_context, UnverifiedScriptArgument, ScriptSourceVerificationError,
    )
except ModuleNotFoundError:
    from scripts.script_v2_compat import (
        plan_script_v2, verify_script_v2_source, build_script_v2_context, UnverifiedScriptArgument, ScriptSourceVerificationError,
    )

try:
    from loon_script_v2 import V2ArgumentObject, V2Script, is_script_v2_line, parse_script_v2_line
except ModuleNotFoundError:
    from scripts.loon_script_v2 import V2ArgumentObject, V2Script, is_script_v2_line, parse_script_v2_line

try:
    from loon_rewrite_v2 import (
        RewriteV2Error,
        UnsupportedV2Condition,
        V2Action,
        V2Array,
        V2Number,
        V2Regex,
        V2String,
        V2UrlCondition,
        V2Value,
        V2Variable,
        is_rewrite_v2_line,
        parse_rewrite_v2_line,
        parse_url_only_condition,
    )
except ModuleNotFoundError:
    from scripts.loon_rewrite_v2 import (
        RewriteV2Error,
        UnsupportedV2Condition,
        V2Action,
        V2Array,
        V2Number,
        V2Regex,
        V2String,
        V2UrlCondition,
        V2Value,
        V2Variable,
        is_rewrite_v2_line,
        parse_rewrite_v2_line,
        parse_url_only_condition,
    )


class UnverifiedRewriteV2RegexFlags(RewriteV2Error):
    """Raised when Loon regex flags have no verified Surge equivalent."""


class UnverifiedScriptV2(ValueError):
    """Valid Script V2 functionality that cannot yet be preserved in Surge."""


class UnverifiedRewriteV2Literal(RewriteV2Error):
    """A source literal would become an active Surge module substitution."""


WINDOWS_INVALID_FILENAME_CHARS = set('<>:"/\\|?*')
SECTION_ORDER = (
    "General",
    "Host",
    "IP Rewrite",
    "Rule",
    "URL Rewrite",
    "Header Rewrite",
    "Body Rewrite",
    "Map Local",
    "Panel",
    "Script",
    "MITM",
)
JSON_PATH_KEY_PATTERN = r"""[^.\[\]'"\\\s\x00-\x1f\x7f]+"""
JSON_PATH_BRACKET_PATTERN = r"""\[(?:-?[0-9]+|'[^'"\\\[\]\x00-\x1f\x7f]*'|"[^'"\\\[\]\x00-\x1f\x7f]*")\]"""
JSON_PATH_PATTERN = re.compile(
    rf"(?:\.?{JSON_PATH_KEY_PATTERN}|{JSON_PATH_BRACKET_PATTERN})"
    rf"(?:\.{JSON_PATH_KEY_PATTERN}|{JSON_PATH_BRACKET_PATTERN})*"
)
LOON_USER_AGENT = "Loon/860 CFNetwork/3826.500.111.2.2 Darwin/24.4.0"
LEGACY_HTTP_SCRIPT_TIMEOUT = "10"
FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})
BASE_MODULE_FEATURE_REQUIREMENT = "CORE_VERSION>=20"
SURGE_5_14_FEATURE_REQUIREMENT = "CORE_VERSION>=6008000"
SURGE_5_23_FEATURE_REQUIREMENT = "CORE_VERSION>=6010000"
SURGE_6_1_FEATURE_REQUIREMENT = "CORE_VERSION>=6013000"
SUPPORTED_LOON_SECTIONS = frozenset({"argument", "general", "host", "ip rewrite", "rule", "rewrite", "script", "mitm"})
DOMAIN_RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
IP_RULE_TYPES = {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}
LOGICAL_RULE_TYPES = {"AND", "OR", "NOT"}
RULE_TYPE_ALIASES = {"IPASN": "IP-ASN"}
SUPPORTED_RULE_TYPES = frozenset(
    DOMAIN_RULE_TYPES
    | IP_RULE_TYPES
    | LOGICAL_RULE_TYPES
    | {"DEST-PORT", "PROTOCOL", "SRC-PORT", "URL-REGEX", "USER-AGENT", "PROCESS-NAME"}
)
RULE_TYPE_OPTIONS = {
    **{rule_type: {"extended-matching", "pre-matching"} for rule_type in DOMAIN_RULE_TYPES},
    **{rule_type: {"no-resolve", "pre-matching"} for rule_type in IP_RULE_TYPES},
    **{rule_type: {"pre-matching"} for rule_type in LOGICAL_RULE_TYPES},
    "DEST-PORT": {"pre-matching"},
    "PROTOCOL": set(),
    "SRC-PORT": {"pre-matching"},
    "URL-REGEX": {"extended-matching"},
    "USER-AGENT": set(),
    "PROCESS-NAME": set(),
}
PRE_MATCHING_RULE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-SET",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "IP-ASN",
    "SUBNET",
    "DEST-PORT",
    "SRC-PORT",
    "SRC-IP",
}
MODULE_RULE_POLICIES = frozenset({"DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP"})
FATAL_REPORT_KINDS = {
    "unsupported-host",
    "unsupported-ip-rewrite",
    "argument-default",
    "argument-name-collision",
    "argument-parse",
    "general-pass-through",
    "jq-path-inline-failed",
    "mitm-unsupported",
    "unsupported-rule",
    "unsupported-section",
    "unsupported-header-rewrite",
    "unsupported-rewrite",
    "unsupported-script",
    "unsupported-system",
    "source-quality",
    "source-repair-blocked",
    "script-verification",
}
LOON_SCRIPT_COMMON_PROPERTIES = {
    "argument",
    "debug",
    "enable",
    "engine",
    "script-path",
    "script-update-interval",
    "tag",
    "timeout",
}
LOON_SCRIPT_TYPE_PROPERTIES = {
    "cron": {"wake-system"},
    "generic": {"img-url"},
    "http-request": {"ability", "binary-body-mode", "max-size", "requires-body"},
    "http-response": {"ability", "binary-body-mode", "max-size", "requires-body"},
}
NODE_LINK_CHECK_SCRIPT_PATHS = script_locations("NodeLinkCheck/NodeLinkCheck.js")
NODE_LINK_CHECK_SHA256 = "d818e8fe704514e5a091d536095ef67dcea5c1cdb8f337f7616aae71e40ecf00"
WARP_PANEL_SCRIPT_PATH = "https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js"
VERIFIED_SURGE_GENERIC_SCRIPT_PATHS = NODE_LINK_CHECK_SCRIPT_PATHS | {WARP_PANEL_SCRIPT_PATH}
LOON_MOCK_CONTENT_TYPES = {
    "json": "application/json",
    "text": "text/plain",
    "text/event-stream": "text/event-stream",
    "css": "text/css",
    "html": "text/html",
    "javascript": "text/javascript",
    "plain": "text/plain",
    "png": "image/png",
    "gif": "image/gif",
    "jpeg": "image/jpeg",
    "tiff": "image/tiff",
    "svg": "image/svg+xml",
    "mp4": "video/mp4",
    "form-data": "multipart/form-data",
}
# The old URLs returned 404 and their Hub counterparts served HTML on
# 2026-12-26. A temporary download failure never adds entries to this set.
UNAVAILABLE_SCRIPT_URLS = (
    script_locations("CommonScript/replace-body.js") | script_locations("EasyBike/mobileconfig-gateway.js")
)
JQ_COMPATIBILITY_REWRITES = (
    ('type=="object"then', 'type=="object" then'),
    (
        'type=="object"and .name as $name|$name|IN(namesToRemove[])|not',
        'type=="object" and (.name as $name|$name|IN(namesToRemove[])|not)',
    ),
    (')else .end;removeParentIfNameMatches', ') else . end;removeParentIfNameMatches'),
)


class RuleConversionError(ValueError):
    pass


class UnverifiedRule(RuleConversionError):
    """Valid Loon matcher whose target semantics have not been established."""


class JsonRewriteError(ValueError):
    pass


def timestamp() -> str:
    value = datetime.now().astimezone()
    text = value.strftime("%Y-%m-%d %H:%M:%S %z")
    return f"{text[:-2]}:{text[-2:]}"


def split_top_level(text: str | None, delimiter: str = ",", *, keep_empty: bool = False) -> list[str]:
    if not text:
        return []

    items: list[str] = []
    builder: list[str] = []
    quote = ""
    round_depth = 0
    square_depth = 0
    curly_depth = 0
    escaped = False

    for char in text:
        if quote:
            builder.append(char)
            if char == quote and not escaped:
                quote = ""
            escaped = not escaped if char == "\\" else False
            continue

        if char in ("'", '"'):
            quote = char
            escaped = False
            builder.append(char)
        elif char == "(":
            round_depth += 1
            builder.append(char)
        elif char == ")":
            round_depth = max(0, round_depth - 1)
            builder.append(char)
        elif char == "[":
            square_depth += 1
            builder.append(char)
        elif char == "]":
            square_depth = max(0, square_depth - 1)
            builder.append(char)
        elif char == "{":
            curly_depth += 1
            builder.append(char)
        elif char == "}":
            curly_depth = max(0, curly_depth - 1)
            builder.append(char)
        elif char == delimiter and round_depth == 0 and square_depth == 0 and curly_depth == 0:
            item = "".join(builder).strip()
            if item or keep_empty:
                items.append(item)
            builder = []
        else:
            builder.append(char)

    item = "".join(builder).strip()
    if item or keep_empty:
        items.append(item)
    return items


def strip_rule_inline_comment(text: str) -> str:
    quote = ""
    previous = ""

    for index, char in enumerate(text):
        if quote:
            if char == quote and previous != "\\":
                quote = ""
        else:
            if char in ("'", '"'):
                quote = char
            elif (
                char == "/"
                and index + 1 < len(text)
                and text[index + 1] == "/"
                and (index == 0 or text[index - 1].isspace())
            ):
                return text[:index].rstrip()

        previous = char

    return text.strip()


def split_first(text: str | None, delimiter: str) -> tuple[str, str]:
    if text is None:
        return "", ""
    index = text.find(delimiter)
    if index < 0:
        return text, ""
    return text[:index], text[index + len(delimiter) :]


def quote_jq_string(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def surge_argument_name(name: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9_]", "_", name.strip())
    if not normalized:
        return "ARG"
    if not re.match(r"[A-Za-z_]", normalized):
        normalized = "ARG_" + normalized
    return normalized


def surge_argument_placeholder(name: str) -> str:
    return "{{{" + surge_argument_name(name) + "}}}"


def convert_placeholder(text: str) -> str:
    return re.sub(
        r"\{([A-Za-z0-9_.-]+)\}",
        lambda match: surge_argument_placeholder(match.group(1)),
        text,
    )


def convert_argument_value(value: str) -> str:
    converted = convert_placeholder(value.strip())
    unquoted = converted
    if len(unquoted) >= 2 and unquoted[0] == unquoted[-1] and unquoted[0] in ("'", '"'):
        unquoted = unquoted[1:-1]
    return '"' + unquoted.replace('"', '\\"') + '"'


def collect_loon_placeholder_names(text: str) -> set[str]:
    return set(re.findall(r"(?<!\{)\{([A-Za-z0-9_.-]+)\}(?!\})", text))


def convert_json_value(value: str) -> str:
    value = value.strip()
    if re.fullmatch(r"true|false|null|\[\]|\{\}|-?\d+(\.\d+)?", value):
        return value
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return quote_jq_string(value[1:-1])
    return quote_jq_string(value)


def convert_path_to_jq_array(path: str) -> str:
    # Validate before splitting so empty segments cannot broaden a deletion to its parent.
    if not JSON_PATH_PATTERN.fullmatch(path):
        raise JsonRewriteError(f"Invalid or unsupported JSON key path: {path!r}")

    segments: list[str | int] = []
    builder: list[str] = []
    i = 0

    def flush_token() -> None:
        nonlocal builder
        if builder:
            segments.append("".join(builder))
            builder = []

    while i < len(path):
        char = path[i]
        if char == ".":
            flush_token()
        elif char == "[":
            flush_token()
            end = path.find("]", i + 1)
            inside = path[i + 1 : end]
            if inside[0] in ("'", '"'):
                segments.append(inside[1:-1])
            else:
                segments.append(int(inside))
            i = end
        else:
            builder.append(char)
        i += 1

    flush_token()
    return json.dumps(segments, ensure_ascii=False, separators=(",", ":"))


def path_segments(path: str) -> list[str | int]:
    return json.loads(convert_path_to_jq_array(path))


def jq_array(segments: list[str | int]) -> str:
    return json.dumps(segments, ensure_ascii=False, separators=(",", ":"))


# Bound generated batches, not the number or length of input paths.
DELETE_BATCH_SIZE = 32
DELETE_BATCH_BYTES = 2048


def convert_delete_paths_to_jq(paths: list[str]) -> list[str]:
    """Batch sibling object keys within one delete action, in source order."""
    if not paths:
        raise JsonRewriteError("JSON delete requires at least one key path")
    result: list[str] = []
    batch: list[str] = []
    parent = None
    size = 0

    def flush() -> None:
        if batch:
            result.append(quote_jq_expression("delpaths([" + ",".join(batch) + "])"))
            batch.clear()

    for path in paths:
        segments = path_segments(path)
        encoded = jq_array(segments)
        # Array indexes can shift after each deletion. A parent/child pair
        # or a dynamic path must also keep its individual execution boundary.
        static_object = all(isinstance(key, str) and "{{{" not in key for key in segments)
        extra = len(encoded.encode("utf-8")) + 1
        if (not static_object or segments[:-1] != parent or encoded in batch
                or len(batch) >= DELETE_BATCH_SIZE or size + extra > DELETE_BATCH_BYTES):
            flush()
        if not batch:
            parent = segments[:-1]
            size = len("delpaths()") + 1
        batch.append(encoded)
        size += extra
        if not static_object:
            flush()
    flush()
    return result


def convert_delete_source_to_jq(
    text: str,
    report: list[dict[str, str]],
    file: str,
    line: str,
) -> list[str]:
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        expression = stripped[1:-1].strip()
        if re.match(r"^(?:del|delpaths)\s*\(", expression):
            add_report(
                report,
                file,
                "rewrite-action-corrected",
                "JSON delete contains a complete JQ expression; converted as JQ instead of splitting it into key paths.",
                line,
            )
            return [quote_jq_expression(expression)]

    paths = [item for item in re.split(r"\s+", stripped) if item]
    return convert_delete_paths_to_jq(paths)


def convert_replace_pair_to_jq(path_text: str, value_text: str) -> str:
    segments = path_segments(path_text)
    parent = jq_array(segments[:-1])
    key = json.dumps(segments[-1], ensure_ascii=False, separators=(",", ":"))
    path = jq_array(segments)
    value = convert_json_value(value_text)
    return quote_jq_expression(
        f"if (try (getpath({parent}) | has({key})) catch false) then (setpath({path}; {value})) else . end"
    )


def convert_replace_pairs_to_jq(text: str) -> list[str]:
    tokens = [token for token in re.split(r"\s+", text.strip()) if token]
    if not tokens or len(tokens) % 2:
        raise JsonRewriteError("JSON replace requires complete key-path/value pairs")
    parts: list[str] = []
    for index in range(0, len(tokens), 2):
        parts.append(convert_replace_pair_to_jq(tokens[index], tokens[index + 1]))
    return parts


def fetch_script_source(url: str) -> bytes:
    """Download bounded source bytes for verification without executing JavaScript."""
    data, _, content_type = download_script(url, 30, LOON_USER_AGENT)
    if content_type == "text/html":
        raise ValueError("Expected JavaScript but received HTML")
    return data


def fetch_jq_path(url: str) -> str:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": LOON_USER_AGENT,
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh-Hans;q=0.9",
        },
    )
    with open_resource(request, timeout=30) as response:
        return response.read().decode("utf-8")


def checked_remote_jq_program(program: str) -> str:
    """Remote JQ is literal program text, never a source of module variables."""
    if not isinstance(program, str):
        raise JsonRewriteError("Remote JQ resource did not provide text")
    if re.search(r"\{\{\{.*?\}\}\}", program, flags=re.DOTALL):
        raise JsonRewriteError("Remote JQ contains an unproven Surge module placeholder")
    return compact_jq_program(program)


def quote_jq_expression(text: str) -> str:
    return "'" + compact_jq_program(text) + "'"


def normalize_jq_program(expression: str, report: list[dict[str, str]], file: str, line: str) -> str | None:
    """Share legacy/V2 empty-program policy and known JQ compatibility repairs."""
    expression = compact_jq_program(expression)
    if not expression.strip():
        add_report(report, file, "rewrite-empty-skipped",
                   "Empty JQ expression was skipped because Surge requires a non-empty JQ program.", line)
        return None
    # JQ interpolation can contain nested code and strings. A flat quote scan
    # cannot classify those safely; do not apply historical repairs to them.
    if "\\(" in expression:
        return expression
    original = expression
    for old, new in JQ_COMPATIBILITY_REWRITES:
        # Never rewrite matching text inside a JQ string or a comment.
        positions: set[int] = set()
        quoted = escaped = comment = False
        for index, char in enumerate(expression):
            if comment:
                if char == "\n":
                    comment = False
                continue
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
                continue
            if char == '#':
                comment = True
            elif char == '"':
                quoted = True
            else:
                positions.add(index)
        chunks: list[str] = []
        cursor = 0
        while True:
            at = expression.find(old, cursor)
            if at < 0:
                chunks.append(expression[cursor:])
                break
            chunks.append(expression[cursor:at])
            chunks.append(new if at in positions else old)
            cursor = at + len(old)
        expression = "".join(chunks)
    if expression != original:
        add_report(report, file, "jq-expression-corrected",
                   "Normalized missing JQ token separators and variable-binding grouping so the expression compiles.", line)
    return expression


def convert_jq_expression(text: str, report: list[dict[str, str]], file: str, line: str,
                          jq_loader: Callable[[str], str] | None = None) -> str | None:
    stripped = text.strip()
    match = re.fullmatch(r'jq-path=(["\']?)(.+?)\1', stripped)
    if match:
        url = match.group(2)
        try:
            check_download_url(url)
            expression = checked_remote_jq_program((jq_loader or fetch_jq_path)(url))
        except Exception as exc:
            add_report(report, file, "jq-path-inline-failed", f"Unable to inline jq-path {url}: {exc}", line)
            return text
    else:
        quote = stripped[0] if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"') else ""
        expression = stripped[1:-1] if quote else stripped
    normalized = normalize_jq_program(expression, report, file, line)
    if normalized is None:
        return None
    return quote_jq_expression(normalized)


def parse_properties(text: str | None) -> OrderedDict[str, str]:
    props: OrderedDict[str, str] = OrderedDict()
    for part in split_top_level(text, ","):
        key, value = split_first(part, "=")
        key = key.strip()
        if key:
            props[key] = value.strip()
    return props


def unquote_property_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def unverified_generic_scripts(
    lines: list[str],
    verified_paths: frozenset[str] = VERIFIED_SURGE_GENERIC_SCRIPT_PATHS,
) -> list[tuple[str, str]]:
    unverified: list[tuple[str, str]] = []
    for line in lines:
        match = re.match(r"^generic(?:\s+(.*))?$", line)
        if not match:
            continue
        path = unquote_property_value(parse_properties(match.group(1)).get("script-path", ""))
        if path and path not in verified_paths:
            unverified.append((line, path))
    return unverified


def generic_script_properties(lines: list[str]) -> list[tuple[str, OrderedDict[str, str]]]:
    scripts: list[tuple[str, OrderedDict[str, str]]] = []
    for line in lines:
        match = re.match(r"^generic(?:\s+(.*))?$", line)
        if match:
            scripts.append((line, parse_properties(match.group(1))))
    return scripts


def merge_query_argument(argument: str, key: str, value: str) -> str:
    text = unquote_property_value(argument)
    parts = [part for part in text.split("&") if part]
    keys = {part.partition("=")[0].strip().lower() for part in parts}
    if key.lower() not in keys:
        parts.insert(0, f"{key}={value}")
    return "&".join(parts)


def validate_script_properties(
    script_type: str,
    text: str | None,
    props: OrderedDict[str, str],
    report: list[dict[str, str]],
    file: str,
    line: str,
) -> bool:
    errors: list[str] = []
    duplicate_same_values: set[str] = set()
    seen: dict[str, str] = {}
    for part in split_top_level(text, ","):
        key, value = split_first(part, "=")
        key = key.strip()
        value = value.strip()
        if "=" not in part or not key:
            errors.append(f"Malformed script property: {part}")
            continue
        if key in seen:
            if seen[key] == value:
                duplicate_same_values.add(key)
            else:
                errors.append(f"Conflicting duplicate script property: {key}")
        seen[key] = value

    allowed = LOON_SCRIPT_COMMON_PROPERTIES | LOON_SCRIPT_TYPE_PROPERTIES[script_type]
    unknown = sorted(set(props) - allowed)
    if unknown:
        errors.append(f"Unsupported {script_type} property/properties: {', '.join(unknown)}")

    if not props.get("script-path"):
        errors.append("Missing non-empty script-path")

    empty = sorted(key for key, value in props.items() if not value and key != "argument")
    if empty:
        errors.append(f"Empty script property/properties: {', '.join(empty)}")

    if script_type == "generic" and unquote_property_value(props.get("script-path", "")) == WARP_PANEL_SCRIPT_PATH:
        tag = props.get("tag", "")
        quote = ""
        escaped = False
        for char in tag:
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
            elif char in ('"', "'"):
                quote = char
        if quote:
            errors.append("Unable to parse unbalanced WARP tag quoting safely")
        if tag.startswith(('"', "'")) and not re.fullmatch(r'''(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')''', tag):
            errors.append("Malformed quoted WARP tag")

    for key in ("binary-body-mode", "debug", "requires-body", "wake-system"):
        if key in props and props[key].lower() not in {"true", "false"}:
            errors.append(f"{key} must be true or false")

    if "engine" in props and props["engine"].lower() not in {"auto", "jsc", "webview"}:
        errors.append("engine must be auto, jsc, or webview")

    if "enable" in props:
        enable = props["enable"]
        normalized = normalized_argument_default(enable)
        if not enable_argument_name(enable) and normalized not in {"true", "false", "1", "0", "on", "off", "yes", "no"}:
            errors.append("enable must be a boolean value or an {Argument} placeholder")

    if errors:
        add_report(report, file, "unsupported-script", "; ".join(errors), line)
        return False
    if duplicate_same_values:
        add_report(
            report,
            file,
            "script-property-corrected",
            "Removed duplicate script property/properties with identical values: "
            + ", ".join(sorted(duplicate_same_values)),
            line,
        )
    return True


def collect_argument_defaults(lines: list[str]) -> OrderedDict[str, str]:
    defaults: OrderedDict[str, str] = OrderedDict()
    for line in lines:
        name, value = split_first(line, "=")
        if not value:
            continue
        parts = split_top_level(value, ",")
        if len(parts) >= 2:
            defaults[name.strip()] = parts[1].strip()
    return defaults


def normalized_argument_default(value: str) -> str:
    normalized = value.strip()
    if len(normalized) >= 2 and normalized[0] == normalized[-1] and normalized[0] in ("'", '"'):
        normalized = normalized[1:-1]
    return normalized.strip().lower()


def surge_toggle_default(value: str) -> str:
    normalized = normalized_argument_default(value)
    return "#" if normalized in {"", "false", "0", "off", "no", "#"} else ""


def enable_argument_name(value: str) -> str | None:
    match = re.fullmatch(r"\{([A-Za-z0-9_.-]+)\}", value.strip())
    if match:
        return match.group(1)
    return None


def collect_enable_argument_names(lines: list[str]) -> set[str]:
    names: set[str] = set()
    for line in lines:
        match = re.match(r"^(?:http-request|http-response)\s+\S+(?:\s+(.*))?$", line)
        if not match:
            match = re.match(r"^cron\s+\S+(?:\s+(.*))?$", line)
        if not match:
            match = re.match(r"^generic(?:\s+(.*))?$", line)
        if not match:
            continue
        props = parse_properties(match.group(1))
        if "enable" in props:
            name = enable_argument_name(props["enable"])
            if name:
                names.add(name)
    return names


def collect_script_argument_names(lines: list[str]) -> set[str]:
    names: set[str] = set()
    for line in lines:
        match = re.match(r"^(?:http-request|http-response)\s+\S+(?:\s+(.*))?$", line)
        if match:
            props = parse_properties(match.group(1))
            if "argument" in props:
                names.update(collect_loon_placeholder_names(props["argument"]))
            continue

        match = re.match(r"^cron\s+(\S+)(?:\s+(.*))?$", line)
        if match:
            cron, props_text = match.groups()
            names.update(collect_loon_placeholder_names(cron))
            props = parse_properties(props_text)
            if "argument" in props:
                names.update(collect_loon_placeholder_names(props["argument"]))
            continue

        match = re.match(r"^generic(?:\s+(.*))?$", line)
        if match:
            props = parse_properties(match.group(1))
            if "argument" in props:
                names.update(collect_loon_placeholder_names(props["argument"]))
    return names


def collect_enable_toggle_defaults(
    lines: list[str],
    argument_defaults: dict[str, str],
    shared_argument_names: set[str],
) -> dict[str, str]:
    defaults: dict[str, str] = {}
    for name in collect_enable_argument_names(lines):
        if name in shared_argument_names:
            continue
        if name in argument_defaults:
            defaults[name] = surge_toggle_default(argument_defaults[name])
    return defaults


def add_report(report: list[dict[str, str]], file: str, kind: str, message: str, line: str) -> None:
    report.append({"file": file, "kind": kind, "message": message, "line": line})


def fatal_report_items(report: list[dict[str, str]]) -> list[dict[str, str]]:
    return [item for item in report if item["kind"] in FATAL_REPORT_KINDS]


def fatal_report_message(items: list[dict[str, str]]) -> str:
    details = "\n".join(
        f"- {item['file']} [{item['kind']}]: {item['message']}\n  {item['line']}" for item in items
    )
    return f"Conversion stopped because {len(items)} item(s) could not be converted safely:\n{details}"


def available_argument_name(base: str, source_text: str, argument_defaults: dict[str, str]) -> str:
    reserved = {surge_argument_name(name) for name in argument_defaults}
    # An undeclared source reference must still be diagnosed after conversion.
    reserved.update(surge_argument_name(name) for name in re.findall(r"\{([A-Za-z0-9_.-]+)\}", source_text))
    name = base
    suffix = 1
    while name in reserved:
        suffix += 1
        name = f"{base}{suffix}"
    return name


def is_wrapped_parentheses(text: str) -> bool:
    if len(text) < 2 or text[0] != "(" or text[-1] != ")":
        return False

    quote = ""
    depth = 0
    previous = ""

    for index, char in enumerate(text):
        if quote:
            if char == quote and previous != "\\":
                quote = ""
            previous = char
            continue

        if char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and index != len(text) - 1:
                return False
            if depth < 0:
                return False
        previous = char

    return depth == 0


def strip_wrapping_parentheses(text: str) -> str:
    stripped = text.strip()
    if is_wrapped_parentheses(stripped):
        return stripped[1:-1].strip()
    return stripped


def rule_matcher_types(text: str) -> set[str]:
    """Inspect rule fields, never type-like text inside a matcher value."""
    parts = split_top_level(strip_wrapping_parentheses(text), ",")
    if not parts:
        return set()
    source_type = parts[0].strip().upper()
    rule_type = RULE_TYPE_ALIASES.get(source_type, source_type)
    types = {rule_type}
    if rule_type in LOGICAL_RULE_TYPES and len(parts) >= 2:
        for child in split_top_level(strip_wrapping_parentheses(parts[1]), ","):
            types.update(rule_matcher_types(child))
    return types


def convert_logical_matcher_group(text: str) -> str:
    inner = strip_wrapping_parentheses(text)
    converted: list[str] = []
    unverified: UnverifiedRule | None = None
    for item in split_top_level(inner, ",", keep_empty=True):
        matcher = strip_wrapping_parentheses(item)
        if not matcher:
            raise RuleConversionError("Logical rule contains an empty matcher")
        try:
            converted.append(f"({convert_rule_line(matcher, matcher_only=True)})")
        except UnverifiedRule as exc:
            # Still diagnose malformed siblings before an eligibility exclusion.
            unverified = unverified or exc
    if unverified:
        raise unverified
    if not converted:
        raise RuleConversionError("Logical rule contains no matchers")
    return "(" + ",".join(converted) + ")"


def matcher_supports_pre_matching(text: str) -> bool:
    parts = split_top_level(text, ",")
    if not parts:
        return False

    rule_type = RULE_TYPE_ALIASES.get(parts[0].strip().upper(), parts[0].strip().upper())
    if rule_type in LOGICAL_RULE_TYPES and len(parts) >= 2:
        return logical_group_supports_pre_matching(parts[1])
    return rule_type in PRE_MATCHING_RULE_TYPES


def logical_group_supports_pre_matching(text: str) -> bool:
    inner = strip_wrapping_parentheses(text)
    items = split_top_level(inner, ",")
    return bool(items) and all(matcher_supports_pre_matching(strip_wrapping_parentheses(item)) for item in items)


def convert_rule_line(line: str, matcher_only: bool = False, *, proxy_argument: str = "ProxyPolicy") -> str:
    normalized = line.strip()
    parts = split_top_level(normalized, ",", keep_empty=True)
    if not parts:
        raise RuleConversionError("Rule has no fields")
    if not all(parts):
        raise RuleConversionError("Rule contains an empty field")

    source_rule_type = parts[0].strip().upper()
    rule_type = RULE_TYPE_ALIASES.get(source_rule_type, source_rule_type)
    if rule_type not in SUPPORTED_RULE_TYPES:
        raise RuleConversionError(f"Unsupported Loon rule type: {source_rule_type or '<empty>'}")
    parts[0] = rule_type

    min_parts = 2 if matcher_only else 3
    if len(parts) < min_parts:
        raise RuleConversionError(f"{rule_type} rule has too few fields")

    option_start = 2 if matcher_only else 3
    unknown_options = [
        part.strip()
        for part in parts[option_start:]
        if part.strip().lower() not in RULE_TYPE_OPTIONS[rule_type]
    ]
    if unknown_options:
        raise RuleConversionError(
            f"Unsupported {rule_type} rule option(s): {', '.join(unknown_options)}"
        )

    if rule_type == "PROCESS-NAME":
        pattern = unquote_property_value(parts[1])
        if not pattern:
            raise RuleConversionError("PROCESS-NAME requires a non-empty expression")
        if not pattern.startswith("/"):
            raise UnverifiedRule("PROCESS-NAME filename matching is case-insensitive in Loon but case-sensitive in Surge")
        if not pattern.endswith("/") and any(char in pattern for char in "[]\\"):
            raise UnverifiedRule("PROCESS-NAME path character classes/backslashes have no documented equivalent in Surge")

    if rule_type in LOGICAL_RULE_TYPES:
        parts[1] = convert_logical_matcher_group(parts[1])
        if rule_type == "NOT" and "PROCESS-NAME" in rule_matcher_types(",".join(parts)):
            raise UnverifiedRule("Loon does not invert unknown process information in NOT; Surge equivalence is not documented")

    options = list(dict.fromkeys(part.lower() for part in parts[option_start:]))
    if rule_type in DOMAIN_RULE_TYPES | {"URL-REGEX"} and "extended-matching" not in options:
        options.append("extended-matching")
    policy = "" if matcher_only else parts[2].upper()
    if "pre-matching" in options:
        supported = (
            logical_group_supports_pre_matching(parts[1])
            if rule_type in LOGICAL_RULE_TYPES else rule_type in PRE_MATCHING_RULE_TYPES
        )
        if not (policy in MODULE_RULE_POLICIES and policy.startswith("REJECT") and supported):
            options.remove("pre-matching")
    if not matcher_only:
        parts[2] = f'"{surge_argument_placeholder(proxy_argument)}"' if policy == "PROXY" else policy
    return ",".join(parts[:option_start] + options)


def is_bare_domain_rule(line: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+", line.strip()))


def append_unique_rule(output: list[str], line: str) -> None:
    if line not in output:
        output.append(line)


def ensure_mock_option(mock: str, key: str, value: str) -> str:
    if re.search(rf"\b{re.escape(key)}=", mock):
        return mock
    return f"{mock} {key}={value}".strip()


MOCK_OPTION_KEYS = ("data-type", "data-path", "data", "status-code", "header", "mock-data-is-base64")


def normalize_spaces(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def mock_option_value(mock: str, key: str) -> str | None:
    match = re.search(rf"(?:(?<=^)|(?<=\s)){re.escape(key)}=(\"[^\"]*\"|\S+)", mock)
    if not match:
        return None
    value = match.group(1)
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def set_mock_scalar_option(mock: str, key: str, value: str) -> str:
    replacement = f"{key}={value}"
    if re.search(rf"(?:(?<=^)|(?<=\s)){re.escape(key)}=", mock):
        return re.sub(rf"(?:(?<=^)|(?<=\s)){re.escape(key)}=\S+", replacement, mock, count=1)
    return f"{replacement} {mock}".strip()


def remove_mock_scalar_option(mock: str, key: str) -> str:
    return normalize_spaces(re.sub(rf"(?:(?<=^)|(?<=\s)){re.escape(key)}=\S+", "", mock, count=1))


def find_quoted_mock_option(mock: str, key: str) -> tuple[int, int] | None:
    match = re.search(rf"(?:(?<=^)|(?<=\s)){re.escape(key)}=\"", mock)
    if not match:
        return None

    value_start = match.end()
    next_option = "|".join(re.escape(item) for item in MOCK_OPTION_KEYS)
    tail = mock[value_start:]
    closing_before_next = re.search(rf"\"\s+(?:{next_option})=", tail)
    if closing_before_next:
        return value_start, value_start + closing_before_next.start()

    closing_quote = mock.rfind('"')
    if closing_quote < value_start:
        return None
    return value_start, closing_quote


def quoted_mock_option_value(mock: str, key: str) -> str | None:
    span = find_quoted_mock_option(mock, key)
    if not span:
        return None
    value_start, value_end = span
    return mock[value_start:value_end]


def replace_quoted_mock_option_value(mock: str, key: str, value: str) -> str:
    span = find_quoted_mock_option(mock, key)
    if not span:
        return mock
    value_start, value_end = span
    return mock[:value_start] + value + mock[value_end:]


def looks_like_json_text(value: str) -> bool:
    stripped = value.strip()
    return (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]"))


def normalize_mock_inline_data(mock: str, original_data_type: str | None) -> str:
    data_value = quoted_mock_option_value(mock, "data")
    if data_value is None:
        return mock

    if mock_option_value(mock, "mock-data-is-base64") == "true":
        mock = set_mock_scalar_option(mock, "data-type", "base64")
        return remove_mock_scalar_option(mock, "mock-data-is-base64")

    if '"' not in data_value and "\n" not in data_value and "\r" not in data_value:
        return mock

    encoded = base64.b64encode(data_value.encode("utf-8")).decode("ascii")
    mock = set_mock_scalar_option(mock, "data-type", "base64")
    mock = replace_quoted_mock_option_value(mock, "data", encoded)
    if mock_option_value(mock, "header") is None:
        if original_data_type == "json" or looks_like_json_text(data_value):
            mock = ensure_mock_option(mock, "header", '"Content-Type:application/json"')
        else:
            mock = ensure_mock_option(mock, "header", '"Content-Type:text/plain"')
    return mock


def convert_mock_response_options(text: str) -> str:
    mock = re.sub(r"^mock-response-body\s+", "", text)
    original_data_type = mock_option_value(mock, "data-type")

    if re.search(r"\bdata-path=", mock):
        if re.search(r"\bdata-type=", mock):
            mock = re.sub(r"\bdata-type=\S+", "data-type=file", mock, count=1)
        else:
            mock = f"data-type=file {mock}"
        mock = re.sub(r"\bdata-path=", "data=", mock, count=1)
        content_type = LOON_MOCK_CONTENT_TYPES.get(original_data_type or "")
        if content_type:
            mock = ensure_mock_option(mock, "header", f'"Content-Type:{content_type}"')
    elif original_data_type in {"json", "text/event-stream"}:
        mock = set_mock_scalar_option(mock, "data-type", "text")
        mock = ensure_mock_option(mock, "header", f'"Content-Type:{LOON_MOCK_CONTENT_TYPES[original_data_type]}"')
    else:
        mock = normalize_mock_inline_data(mock, original_data_type)

    if not re.search(r"\bdata-path=", mock):
        mock = normalize_mock_inline_data(mock, original_data_type)

    if not re.search(r"(?:(?<=^)|(?<=\s))data=", mock) and original_data_type in {"text", "plain", "text/event-stream"}:
        mock = ensure_mock_option(mock, "data", '""')
        mock = ensure_mock_option(mock, "status-code", "200")
        mock = ensure_mock_option(mock, "header", f'"Content-Type:{LOON_MOCK_CONTENT_TYPES[original_data_type]}"')

    mock = ensure_mock_option(mock, "status-code", "200")
    status_text = mock_option_value(mock, "status-code")
    if status_text is None or not re.fullmatch(r"\d{3}", status_text) or not 200 <= int(status_text) <= 999:
        raise ValueError("Surge Map Local status-code must be between 200 and 999")
    return mock


def quote_property_value(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped
    return '"' + stripped.replace('"', '\\"') + '"'


def format_script_pattern(pattern: str) -> str:
    if any(char in pattern for char in (",", " ")):
        return quote_property_value(pattern)
    return pattern


def clean_hostname_list(text: str) -> str:
    return ", ".join(item.strip() for item in split_top_level(text, ",") if item.strip())


def v2_constant_string(value: V2Value, description: str) -> str:
    if not isinstance(value, V2String) or any(isinstance(part, V2Variable) for part in value.parts):
        raise RewriteV2Error(f"{description} must be a constant string")
    return "".join(part for part in value.parts if isinstance(part, str))


def v2_literal_surge_macros(value: V2Value) -> set[str]:
    if isinstance(value, V2String):
        literals = [part for part in value.parts if isinstance(part, str)]
    elif isinstance(value, V2Regex):
        literals = [value.pattern]
    elif isinstance(value, V2Array):
        return set().union(*(v2_literal_surge_macros(item) for item in value.items))
    else:
        return set()
    return {match.group(0) for literal in literals
            for match in re.finditer(r"\{\{\{[A-Za-z_][A-Za-z0-9_]*\}\}\}", literal)}


def v2_regex_capture_group_count(pattern: str) -> int:
    count = 0
    in_character_class = False
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            in_character_class = True
        elif char == "]" and in_character_class:
            in_character_class = False
        elif char == "(" and not in_character_class:
            if not pattern.startswith("?", index + 1):
                count += 1
            elif pattern.startswith("?<", index + 1) and not pattern.startswith(("?<=", "?<!"), index + 1):
                count += 1
        index += 1
    return count


def reject_v2_url_action_capture_syntax(value: V2Value, description: str) -> None:
    if not isinstance(value, V2String):
        return
    if any(isinstance(part, str) and re.search(r"\$\d+", part) for part in value.parts):
        raise RewriteV2Error(
            f"{description} uses $n syntax; Loon URL Actions require a named condition capture such as ${{item.1}}"
        )


def v2_render_template(
    value: V2Value,
    condition: V2UrlCondition,
    argument_names: set[str],
    description: str,
    *,
    allow_url_captures: bool = False,
) -> str:
    if isinstance(value, V2Variable):
        parts: tuple[str | V2Variable, ...] = (value,)
    elif isinstance(value, V2String):
        parts = value.parts
    else:
        raise RewriteV2Error(f"{description} must be a string")

    rendered: list[str] = []
    for part in parts:
        if isinstance(part, str):
            rendered.append(part)
            continue

        capture = re.fullmatch(r"(.+)\.(\d+)", part.name)
        if capture and capture.group(1) == condition.capture_name:
            if not allow_url_captures:
                raise RewriteV2Error(f"{description} cannot preserve URL capture variable ${{{part.name}}} in Surge")
            capture_index = int(capture.group(2))
            if str(capture_index) != capture.group(2):
                raise RewriteV2Error(f"{description} uses a non-canonical capture index: {capture.group(2)}")
            capture_count = v2_regex_capture_group_count(condition.regex.pattern)
            if capture_index > capture_count:
                raise RewriteV2Error(
                    f"{description} references capture {capture_index}, but the URL condition has {capture_count} group(s)"
                )
            rendered.append(f"${capture_index}")
        elif part.name in argument_names:
            rendered.append(surge_argument_placeholder(part.name))
        else:
            raise RewriteV2Error(f"{description} references unsupported or undefined variable ${{{part.name}}}")
    return "".join(rendered)


def v2_regex_pattern(value: V2Value, description: str, *, allow_ignore_case: bool = False) -> str:
    if not isinstance(value, V2Regex):
        raise RewriteV2Error(f"{description} must be a regular expression")
    if value.flags == "i" and allow_ignore_case:
        # Scoped ICU flags preserve capture numbering and the original pattern's anchors.
        return f"(?i:{value.pattern})"
    if value.flags:
        raise UnverifiedRewriteV2RegexFlags(f"{description} uses Loon regex flags /{value.flags}")
    return value.pattern


def v2_url_pattern(condition: V2UrlCondition) -> str:
    pattern = v2_regex_pattern(condition.regex, "URL condition", allow_ignore_case=True)
    if re.search(r"\s", pattern):
        raise RewriteV2Error("URL condition contains literal whitespace that cannot be emitted as a Surge pattern token")
    return pattern


def v2_body_regex_pattern(value: V2Value, description: str) -> str:
    if not isinstance(value, V2Regex):
        raise RewriteV2Error(f"{description} must be a regular expression")
    enabled = "".join(flag for flag in "ims" if flag in value.flags)
    disabled = "".join(flag for flag in "ims" if flag not in value.flags)
    # Surge enables multiline anchors for Body Rewrite. Set every flag
    # explicitly to match Loon V2, including the unflagged case. A leading
    # modifier also preserves captures and trailing extended-mode comments.
    modifier = enabled + ("-" + disabled if disabled else "")
    return f"(?{modifier}){value.pattern}"


def v2_integer(value: V2Value, description: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if not isinstance(value, V2Number) or not re.fullmatch(r"-?\d+", value.text):
        raise RewriteV2Error(f"{description} must be an integer")
    result = int(value.text)
    if minimum is not None and result < minimum or maximum is not None and result > maximum:
        raise RewriteV2Error(f"{description} must be between {minimum} and {maximum}")
    return result


def expand_v2_arguments(action: V2Action, expected: int) -> list[tuple[V2Value, ...]]:
    if len(action.arguments) != expected:
        raise RewriteV2Error(f"{action.name} expects {expected} arguments, got {len(action.arguments)}")

    arrays = [argument for argument in action.arguments if isinstance(argument, V2Array)]
    if not arrays:
        return [action.arguments]
    if len(arrays) != expected:
        raise RewriteV2Error(f"{action.name} cannot mix array and scalar arguments")

    lengths = {len(array.items) for array in arrays}
    if lengths == {0}:
        raise RewriteV2Error(f"{action.name} array arguments cannot be empty")
    if len(lengths) != 1:
        raise RewriteV2Error(f"{action.name} array arguments must have equal lengths")
    return [tuple(array.items[index] for array in arrays) for index in range(next(iter(lengths)))]


def single_v2_arguments(action: V2Action, expected: int) -> tuple[V2Value, ...]:
    if len(action.arguments) != expected:
        raise RewriteV2Error(f"{action.name} expects {expected} arguments, got {len(action.arguments)}")
    if any(isinstance(argument, V2Array) for argument in action.arguments):
        raise RewriteV2Error(f"{action.name} does not support batch array arguments")
    return action.arguments


def quote_surge_rewrite_token(value: str, description: str, *, always: bool = False) -> str:
    if "\n" in value or "\r" in value:
        raise RewriteV2Error(f"{description} contains a newline that cannot be represented safely in one Surge line")
    if not always and value and not re.search(r"\s", value) and not any(quote in value for quote in ("'", '"')):
        return value
    return "'" + value.replace("'", "\\'") + "'"


def v2_json_value(value: V2Value, description: str) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, V2Number):
        return value.text
    if isinstance(value, V2String):
        if any(isinstance(part, V2Variable) for part in value.parts):
            raise RewriteV2Error(f"{description} contains a dynamic variable whose JSON type cannot be preserved")
        return json.dumps("".join(part for part in value.parts if isinstance(part, str)), ensure_ascii=False)
    if isinstance(value, V2Variable):
        raise RewriteV2Error(f"{description} uses a typed plugin variable that cannot be safely embedded in Surge JQ")
    raise RewriteV2Error(f"{description} uses an unsupported JSON value")


def v2_map_local_inline(pattern: str, body: str, status: int, content_type: str | None = None) -> str:
    if body:
        encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")
        result = f'{pattern} data-type=base64 data="{encoded}" status-code={status}'
    else:
        result = f'{pattern} data-type=text data="" status-code={status}'
    if content_type:
        result += f' header="Content-Type:{content_type}"'
    return result


def v2_surge_map_local_status(status: int, description: str) -> int:
    if not 200 <= status <= 999:
        raise RewriteV2Error(f"{description} {status} is outside Surge Map Local's 200-999 range")
    return status


def convert_v2_url_action(
    action: V2Action,
    phase: str,
    pattern: str,
    condition: V2UrlCondition,
    argument_names: set[str],
) -> list[tuple[str, str]] | None:
    if action.name == "url.replace":
        if phase != "request":
            raise RewriteV2Error("url.replace is only valid in the request phase")
        arguments = single_v2_arguments(action, 1)
        reject_v2_url_action_capture_syntax(arguments[0], "url.replace replacement")
        replacement = v2_render_template(
            arguments[0], condition, argument_names, "url.replace replacement", allow_url_captures=True
        )
        if re.search(r"\s", replacement):
            raise RewriteV2Error("url.replace replacement contains literal whitespace")
        return [("URL Rewrite", f"{pattern} {replacement} header")]

    if action.name == "redirect":
        if phase != "request":
            raise RewriteV2Error("redirect is only valid in the request phase")
        arguments = single_v2_arguments(action, 2)
        status = v2_integer(arguments[0], "redirect status")
        if status not in (302, 307):
            raise RewriteV2Error("Surge URL Rewrite redirect status must be 302 or 307")
        reject_v2_url_action_capture_syntax(arguments[1], "redirect replacement")
        replacement = v2_render_template(
            arguments[1], condition, argument_names, "redirect replacement", allow_url_captures=True
        )
        if re.search(r"\s", replacement):
            raise RewriteV2Error("redirect replacement contains literal whitespace")
        return [("URL Rewrite", f"{pattern} {replacement} {status}")]

    return None


def convert_v2_reject_action(action: V2Action, phase: str, pattern: str) -> list[tuple[str, str]] | None:
    if not action.name.startswith("reject"):
        return None
    if phase != "request":
        raise RewriteV2Error(f"{action.name} is only valid in the request phase")
    if action.name == "reject_video":
        raise RewriteV2Error("reject_video has no verified native Surge Map Local equivalent")

    if action.name == "reject":
        if len(action.arguments) not in (1, 2):
            raise RewriteV2Error(f"reject expects 1 or 2 arguments, got {len(action.arguments)}")
        status = v2_surge_map_local_status(
            v2_integer(action.arguments[0], "reject status", 100, 599),
            "reject status",
        )
        body = v2_constant_string(action.arguments[1], "reject body") if len(action.arguments) == 2 else ""
        return [("Map Local", v2_map_local_inline(pattern, body, status, "text/plain" if body else None))]

    status = v2_surge_map_local_status(
        v2_integer(single_v2_arguments(action, 1)[0], f"{action.name} status", 100, 599),
        f"{action.name} status",
    )
    if action.name == "reject_img":
        return [("Map Local", f"{pattern} data-type=tiny-gif status-code={status}")]
    if action.name == "reject_dict":
        return [("Map Local", v2_map_local_inline(pattern, "{}", status, "application/json"))]
    if action.name == "reject_array":
        return [("Map Local", v2_map_local_inline(pattern, "[]", status, "application/json"))]
    raise RewriteV2Error(f"Unsupported Rewrite V2 reject Action: {action.name}")


def convert_v2_header_action(
    action: V2Action,
    phase: str,
    pattern: str,
    condition: V2UrlCondition,
    argument_names: set[str],
) -> list[tuple[str, str]] | None:
    matched = re.fullmatch(r"(request|response)\.header\.(add|set|del|replace)", action.name)
    if not matched:
        return None
    action_phase, operation = matched.groups()
    if action_phase != phase:
        raise RewriteV2Error(f"{action.name} cannot be used in the {phase} phase")

    direction = f"http-{phase}"
    expected = {"add": 2, "set": 2, "del": 1, "replace": 3}[operation]
    converted: list[tuple[str, str]] = []
    for arguments in expand_v2_arguments(action, expected):
        header_name = v2_render_template(arguments[0], condition, argument_names, f"{action.name} header name")
        if not header_name or re.search(r"[\s:]", header_name):
            raise RewriteV2Error(f"{action.name} header name is invalid for Surge")
        quoted_name = quote_surge_rewrite_token(header_name, "Header name")

        if operation == "del":
            converted.append(("Header Rewrite", f"{direction} {pattern} header-del {quoted_name}"))
            continue

        if operation in ("add", "set"):
            header_value = v2_render_template(arguments[1], condition, argument_names, f"{action.name} value")
            quoted_value = quote_surge_rewrite_token(header_value, "Header value")
            if operation == "set":
                converted.append(("Header Rewrite", f"{direction} {pattern} header-del {quoted_name}"))
            converted.append(("Header Rewrite", f"{direction} {pattern} header-add {quoted_name} {quoted_value}"))
            continue

        header_regex = v2_regex_pattern(arguments[1], f"{action.name} regular expression")
        replacement = v2_render_template(arguments[2], condition, argument_names, f"{action.name} replacement")
        converted.append(
            (
                "Header Rewrite",
                f"{direction} {pattern} header-replace-regex {quoted_name} "
                f"{quote_surge_rewrite_token(header_regex, 'Header regular expression', always=True)} "
                f"{quote_surge_rewrite_token(replacement, 'Header replacement', always=True)}",
            )
        )
    return converted


def convert_v2_body_action(
    action: V2Action,
    phase: str,
    pattern: str,
    condition: V2UrlCondition,
    argument_names: set[str],
) -> list[tuple[str, str]] | None:
    matched = re.fullmatch(r"(request|response)\.body\.replace", action.name)
    if not matched:
        return None
    if matched.group(1) != phase:
        raise RewriteV2Error(f"{action.name} cannot be used in the {phase} phase")

    converted: list[tuple[str, str]] = []
    for arguments in expand_v2_arguments(action, 2):
        body_regex = v2_body_regex_pattern(arguments[0], f"{action.name} regular expression")
        replacement = v2_render_template(arguments[1], condition, argument_names, f"{action.name} replacement")
        converted.append(
            (
                "Body Rewrite",
                f"http-{phase} {pattern} "
                f"{quote_surge_rewrite_token(body_regex, 'Body regular expression', always=True)} "
                f"{quote_surge_rewrite_token(replacement, 'Body replacement', always=True)}",
            )
        )
    return converted


def convert_v2_json_action(
    action: V2Action, phase: str, pattern: str, report: list[dict[str, str]], file: str, line: str,
    jq_loader: Callable[[str], str] | None = None,
) -> list[tuple[str, str]] | None:
    matched = re.fullmatch(r"(request|response)\.json\.(add|delete|replace|jq|jq_file)", action.name)
    if not matched:
        return None
    action_phase, operation = matched.groups()
    if action_phase != phase:
        raise RewriteV2Error(f"{action.name} cannot be used in the {phase} phase")

    direction = f"http-{phase}-jq"
    converted: list[tuple[str, str]] = []
    if operation == "delete":
        paths = [v2_constant_string(args[0], f"{action.name} path")
                 for args in expand_v2_arguments(action, 1)]
        return [("Body Rewrite", f"{direction} {pattern} {expression}")
                for expression in convert_delete_paths_to_jq(paths)]

    if operation in ("add", "replace"):
        for arguments in expand_v2_arguments(action, 2):
            path_text = v2_constant_string(arguments[0], f"{action.name} path")
            segments = path_segments(path_text)
            path = jq_array(segments)
            value = v2_json_value(arguments[1], f"{action.name} value")
            if operation == "add":
                expression = f"setpath({path}; {value})"
            else:
                parent = jq_array(segments[:-1])
                key = json.dumps(segments[-1], ensure_ascii=False, separators=(",", ":"))
                expression = (
                    f"if (try (getpath({parent}) | has({key})) catch false) "
                    f"then (setpath({path}; {value})) else . end"
                )
            converted.append(("Body Rewrite", f"{direction} {pattern} {quote_jq_expression(expression)}"))
        return converted

    arguments = single_v2_arguments(action, 1)
    source = v2_constant_string(arguments[0], f"{action.name} expression")
    if operation == "jq_file":
        if not re.match(r"^https?://", source):
            raise RewriteV2Error("Relative jq_file resources are not downloaded with standalone Kelee .lpx files")
        try:
            check_download_url(source)
            source = checked_remote_jq_program((jq_loader or fetch_jq_path)(source))
        except Exception as exc:  # noqa: BLE001 - turn remote resource failures into a fatal conversion report.
            raise RewriteV2Error(f"Unable to inline jq_file {source}: {exc}") from exc
    normalized = normalize_jq_program(source, report, file, line)
    if normalized is not None:
        converted.append(("Body Rewrite", f"{direction} {pattern} {quote_jq_expression(normalized)}"))
    return converted


def convert_v2_mock_action(action: V2Action, phase: str, pattern: str) -> list[tuple[str, str]] | None:
    matched = re.fullmatch(r"(request|response)\.body\.(mock|mock_file)", action.name)
    if not matched:
        return None
    action_phase, operation = matched.groups()
    if action_phase != phase:
        raise RewriteV2Error(f"{action.name} cannot be used in the {phase} phase")
    if phase == "request":
        raise RewriteV2Error(f"{action.name} has no verified native Surge equivalent that also preserves content type")

    minimum = 2
    maximum = 4
    if not minimum <= len(action.arguments) <= maximum:
        raise RewriteV2Error(f"{action.name} expects between {minimum} and {maximum} arguments")
    if any(isinstance(argument, V2Array) for argument in action.arguments):
        raise RewriteV2Error(f"{action.name} does not support batch array arguments")

    content_kind = v2_constant_string(action.arguments[0], f"{action.name} content type")
    if content_kind not in LOON_MOCK_CONTENT_TYPES:
        raise RewriteV2Error(f"{action.name} uses unsupported content type: {content_kind}")
    content_type = LOON_MOCK_CONTENT_TYPES[content_kind]
    status = (
        v2_surge_map_local_status(
            v2_integer(action.arguments[2], f"{action.name} status", 200, 999),
            f"{action.name} status",
        )
        if len(action.arguments) >= 3
        else 200
    )
    base64_mode = action.arguments[3] if len(action.arguments) >= 4 else False
    if not isinstance(base64_mode, bool):
        raise RewriteV2Error(f"{action.name} Base64 flag must be Boolean")

    data = v2_constant_string(action.arguments[1], f"{action.name} body")
    if operation == "mock_file":
        if base64_mode:
            raise RewriteV2Error("response.body.mock_file Base64 resources cannot be represented by Surge Map Local")
        if not re.match(r"^https?://", data):
            raise RewriteV2Error("Relative mock_file resources are not downloaded with standalone Kelee .lpx files")
        escaped_data = data.replace('"', '\\"')
        return [
            (
                "Map Local",
                f'{pattern} data-type=file data="{escaped_data}" status-code={status} '
                f'header="Content-Type:{content_type}"',
            )
        ]

    if base64_mode:
        try:
            base64.b64decode(data, validate=True)
        except Exception as exc:  # noqa: BLE001 - report invalid source data as a conversion error.
            raise RewriteV2Error(f"{action.name} body is not valid Base64") from exc
        encoded = data
    else:
        encoded = base64.b64encode(data.encode("utf-8")).decode("ascii")
    return [
        (
            "Map Local",
            f'{pattern} data-type=base64 data="{encoded}" status-code={status} header="Content-Type:{content_type}"',
        )
    ]


def convert_rewrite_v2_line(
    line: str,
    sections: OrderedDict[str, list[str]],
    report: list[dict[str, str]],
    file: str,
    argument_names: set[str],
    jq_loader: Callable[[str], str] | None = None,
) -> str | None:
    try:
        rewrite = parse_rewrite_v2_line(line)
        condition = parse_url_only_condition(rewrite.condition)
        if any(action.name.endswith(".jq_file") for action in rewrite.actions) and re.search(
            r"(?<!\{)\{[A-Za-z_][A-Za-z0-9_.-]*\}(?!\})", condition.regex.pattern
        ):
            raise UnverifiedRewriteV2Literal(
                "literal placeholder-like URL patterns with remote JQ lack verified local output provenance"
            )
        if condition.capture_name and condition.capture_name in argument_names:
            raise RewriteV2Error(
                f"URL capture name {condition.capture_name!r} conflicts with a declared plugin argument"
            )
        pattern = v2_url_pattern(condition)
        converted: list[tuple[str, str]] = []

        for action in rewrite.actions:
            # [] is a supported no-op (empty JQ), while None means not this action.
            action_lines = None
            converters = (
                lambda: convert_v2_url_action(action, rewrite.phase, pattern, condition, argument_names),
                lambda: convert_v2_reject_action(action, rewrite.phase, pattern),
                lambda: convert_v2_header_action(action, rewrite.phase, pattern, condition, argument_names),
                lambda: convert_v2_body_action(action, rewrite.phase, pattern, condition, argument_names),
                lambda: convert_v2_json_action(action, rewrite.phase, pattern, report, file, line, jq_loader),
                lambda: convert_v2_mock_action(action, rewrite.phase, pattern),
            )
            for converter in converters:
                action_lines = converter()
                if action_lines is not None:
                    break
            if action_lines is None:
                raise RewriteV2Error(f"Unsupported Rewrite V2 Action: {action.name}")
            converted.extend(action_lines)

        if not converted:
            return None
        target_sections = {section for section, _ in converted}
        if len(target_sections) != 1:
            raise RewriteV2Error(
                "Actions cross Surge processing stages; splitting them would not preserve Loon's left-to-right execution order"
            )
        if len(rewrite.actions) > 1 and target_sections & {"URL Rewrite", "Map Local"}:
            raise RewriteV2Error("Multiple terminal URL or mock Actions cannot be represented as one Surge operation")

        literal_macros = v2_literal_surge_macros(condition.regex)
        for action in rewrite.actions:
            for argument in action.arguments:
                literal_macros.update(v2_literal_surge_macros(argument))
        if any(macro in converted_line for macro in literal_macros for _, converted_line in converted):
            raise UnverifiedRewriteV2Literal(
                "literal Surge module placeholders would be interpolated instead of preserved"
            )
        for section, converted_line in converted:
            sections[section].append(converted_line)
    except (UnverifiedRewriteV2RegexFlags, UnverifiedRewriteV2Literal) as exc:
        return str(exc)
    except (RewriteV2Error, JQProgramError) as exc:
        add_report(report, file, "unsupported-rewrite", f"Rewrite V2: {exc}", line)
    return None


def convert_rewrite_line(
    line: str,
    sections: OrderedDict[str, list[str]],
    report: list[dict[str, str]],
    file: str,
    argument_names: set[str] | None = None,
    jq_loader: Callable[[str], str] | None = None,
) -> str | None:
    if is_rewrite_v2_line(line):
        return convert_rewrite_v2_line(line, sections, report, file, argument_names or set(), jq_loader)

    inline_match = re.match(r"^(http-request|http-response)\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line)
    if inline_match:
        kind, pattern, action, rest = inline_match.groups()
        rest = rest or ""

        if action == "response-body-json-jq":
            expression = convert_jq_expression(rest, report, file, line, jq_loader)
            if expression is not None:
                sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
        elif action == "response-body-json-del":
            for expression in convert_delete_source_to_jq(rest, report, file, line):
                sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
        elif action == "response-body-json-replace":
            for expression in convert_replace_pairs_to_jq(rest):
                sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
        elif action in ("response-body-replace-regex", "request-body-replace-regex"):
            first, second = split_first(rest, " ")
            sections["Body Rewrite"].append(f"{kind} {pattern} {first} {second}")
        else:
            add_report(report, file, "unsupported-rewrite", f"Unsupported inline rewrite action: {action}", line)
        return

    match = re.match(r"^(\S+)\s+(\S+)(?:\s+(.*))?$", line)
    if not match:
        add_report(report, file, "unsupported-rewrite", "Unable to parse rewrite line", line)
        return

    pattern, action, rest = match.groups()
    rest = rest or ""

    if action == "reject":
        sections["URL Rewrite"].append(f"{pattern} _ reject")
    elif action == "reject-dict":
        sections["Map Local"].append(f'{pattern} data-type=text data="{{}}" status-code=200 header="Content-Type:application/json"')
    elif action == "reject-img":
        sections["Map Local"].append(f"{pattern} data-type=tiny-gif status-code=200")
    elif action == "reject-200":
        sections["Map Local"].append(f'{pattern} data-type=text data="" status-code=200')
    elif action == "mock-response-body":
        try:
            converted_mock = convert_mock_response_options(rest)
        except ValueError as exc:
            add_report(report, file, "unsupported-rewrite", str(exc), line)
            return
        sections["Map Local"].append(f"{pattern} {converted_mock}")
    elif action == "response-body-json-jq":
        expression = convert_jq_expression(rest, report, file, line, jq_loader)
        if expression is not None:
            sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
    elif action == "response-body-json-del":
        for expression in convert_delete_source_to_jq(rest, report, file, line):
            sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
    elif action == "response-body-json-replace":
        for expression in convert_replace_pairs_to_jq(rest):
            sections["Body Rewrite"].append(f"http-response-jq {pattern} {expression}")
    elif action == "response-body-replace-regex":
        first, second = split_first(rest, " ")
        sections["Body Rewrite"].append(f"http-response {pattern} {first} {second}")
    elif action == "request-body-replace-regex":
        first, second = split_first(rest, " ")
        sections["Body Rewrite"].append(f"http-request {pattern} {first} {second}")
    elif action == "response-header-add":
        sections["Header Rewrite"].append(f"http-response {pattern} header-add {rest}")
    elif action == "header-replace-regex":
        tokens = [token for token in re.split(r"\s+", rest.strip()) if token]
        if len(tokens) >= 3:
            header_name = tokens[0]
            regex = tokens[1]
            value = " ".join(tokens[2:])
            sections["Header Rewrite"].append(f"http-request {pattern} header-replace-regex '{header_name}' '{regex}' '{value}'")
        else:
            add_report(report, file, "unsupported-header-rewrite", "Unable to parse header-replace-regex", line)
    elif action == "header":
        sections["URL Rewrite"].append(f"{pattern} {rest} header")
    elif re.fullmatch(r"\d{3}", action):
        sections["URL Rewrite"].append(f"{pattern} {rest} {action}")
    else:
        add_report(report, file, "unsupported-rewrite", f"Unsupported rewrite action: {action}", line)


def script_enable_prefix(
    props: OrderedDict[str, str],
    argument_defaults: dict[str, str],
    shared_argument_names: set[str],
    report: list[dict[str, str]],
    file: str,
    line: str,
) -> str:
    if "enable" not in props:
        return ""

    name = enable_argument_name(props["enable"])
    if name:
        if name in shared_argument_names:
            prefix = surge_toggle_default(argument_defaults.get(name, ""))
            add_report(
                report,
                file,
                "script-enable-shared-commented" if prefix == "#" else "script-enable-shared-kept",
                "Loon enable argument is also used as a script argument; script line was fixed to the default state to preserve the argument value.",
                line,
            )
            return prefix

        add_report(
            report,
            file,
            "script-enable-toggle-emitted",
            "Loon enable option was emitted as a Surge module line-prefix toggle.",
            line,
        )
        return surge_argument_placeholder(name)

    prefix = surge_toggle_default(props["enable"])
    if prefix == "#":
        add_report(
            report,
            file,
            "script-enable-direct-commented",
            "Loon enable option defaults to false; script line was emitted as a commented Surge line.",
            line,
        )
        return prefix

    add_report(
        report,
        file,
        "script-enable-direct-kept",
        "Loon enable option defaults to true; script was kept and the static enable option was not emitted.",
        line,
    )
    return ""


def script_v2_constant(value: V2Value, description: str) -> str:
    if not isinstance(value, V2String) or any(isinstance(part, V2Variable) for part in value.parts):
        raise UnverifiedScriptV2(f"{description} requires a static String; dynamic plugin values are not mapped")
    text = v2_constant_string(value, description)
    if re.search(r"[\x00-\x1f\x7f]", text):
        raise UnverifiedScriptV2(f"{description} contains control characters")
    if re.search(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}|%[A-Za-z_][A-Za-z0-9_]*%", text):
        raise UnverifiedScriptV2(f"{description} contains literal placeholder-like text")
    return text


def validate_static_cron(cron: str) -> None:
    fields = cron.split()
    if len(fields) not in {5, 6}:
        raise RewriteV2Error("Cron requires five or six fields")
    if any(not re.fullmatch(r"[0-9*,/\-]+", field) for field in fields):
        raise UnverifiedScriptV2("Only static numeric Cron expressions are supported")
    bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    if len(fields) == 6:
        bounds.insert(0, (0, 59))
    for field, (minimum, maximum) in zip(fields, bounds):
        for item in field.split(","):
            match = re.fullmatch(r"(\*|\d+(?:-\d+)?)(?:/(\d+))?", item)
            if not match or match.group(2) is not None and int(match.group(2)) == 0:
                raise RewriteV2Error(f"Invalid Cron field: {field}")
            if match.group(1) != "*":
                values = [int(value) for value in match.group(1).split("-")]
                if any(not minimum <= value <= maximum for value in values) or values[0] > values[-1]:
                    raise RewriteV2Error(f"Cron field outside {minimum}..{maximum}: {field}")


def script_name_has_inline_comment(name: str) -> bool:
    return re.search(r"\s(?:#|;|//)", name) is not None


def surge_script_reference_name(line: str) -> str:
    """Potential runtime identifier, including names behind enable prefixes."""
    name = line.partition(" = ")[0].strip()
    if name.startswith("#"):
        name = name[1:].lstrip()
    return re.sub(r"^(?:\{\{\{[A-Za-z_][A-Za-z0-9_]*\}\}\})+", "", name)


def warp_script_name_problem(name: str) -> str | None:
    """Bounded common name checks for legacy and V2 WARP Panel references."""
    if re.search(r"[\x00-\x1f\x7f]", name):
        return "Script tag contains control characters"
    if re.search(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}|%[A-Za-z_][A-Za-z0-9_]*%", name):
        return "Script tag contains literal placeholder-like text"
    if not name.strip() or name != name.strip() or "=" in name or name.startswith(("#", ";", "//", "[")):
        return "Script tag cannot be represented safely as a Surge script name"
    if script_name_has_inline_comment(name):
        return "Script tag contains a Surge inline-comment delimiter"
    if any(char in name for char in (",", '"', "'", "\\")):
        return "WARP tag contains Panel reference delimiters that are not safely represented"
    return None


def prepare_script_v2(script: V2Script) -> tuple[str | None, list[str]]:
    path = script_v2_constant(script.path, "Script path")
    if script.trigger == "network-changed" or (script.trigger == "generic" and path not in VERIFIED_SURGE_GENERIC_SCRIPT_PATHS):
        raise UnverifiedScriptV2(f"{script.trigger} runtime context and triggers are not verified")
    try:
        parsed_path = urlsplit(path)
    except ValueError as exc:
        raise RewriteV2Error(f"Invalid script URL {path!r}: {exc}") from exc
    if parsed_path.scheme not in {"http", "https"} or not parsed_path.netloc:
        raise UnverifiedScriptV2("Only fixed HTTP(S) script paths can be published as standalone modules")
    if any(char.isspace() or char in '\\"\'' for char in path):
        raise UnverifiedScriptV2("Script path contains unsupported whitespace or quotes")
    if isinstance(script.argument, V2ArgumentObject):
        raise UnverifiedScriptV2("Loon Object $argument cannot be passed as a Surge String argument")
    for name, value in script.properties.items():
        if isinstance(value, V2Variable):
            raise UnverifiedScriptV2(f"Dynamic {name} needs typed plugin argument handling")

    if script.trigger in {"request", "response"}:
        try:
            condition = parse_url_only_condition(script.condition or "")
        except UnsupportedV2Condition as exc:
            raise UnverifiedScriptV2(str(exc)) from exc
        if condition.capture_name:
            raise RewriteV2Error("Script V2 does not allow URL capture bindings")
        try:
            pattern = v2_url_pattern(condition)
        except UnverifiedRewriteV2RegexFlags as exc:
            raise UnverifiedScriptV2(str(exc)) from exc
        parts = [f"type=http-{script.trigger}", f"pattern={format_script_pattern(pattern)}"]
        default_timeout = "20"
    elif script.trigger == "generic":
        parts = ["type=generic"]
        default_timeout = "300"
    else:
        cron = script_v2_constant(script.schedule, "Cron schedule")
        validate_static_cron(cron)
        parts = ["type=cron", f'cronexp="{cron}"']
        default_timeout = "300"
    parts.append(f"script-path={format_script_pattern(path)}")
    # Loon V2 defaults differ from Surge's five-second timeout.
    timeout = script.properties.get("timeout")
    parts.append(f"timeout={timeout.text if isinstance(timeout, V2Number) else default_timeout}")
    for name in ("requires_body", "binary_body_mode", "debug"):
        if name in script.properties:
            parts.append(f"{name.replace('_', '-')}={str(script.properties[name]).lower()}")
    if script.argument is not None:
        argument = script_v2_constant(script.argument, "Script argument")
        # Keep literal braces intact; legacy convert_argument_value treats them as variables.
        parts.append("argument=" + json.dumps(argument, ensure_ascii=False))
    if script.trigger == "generic" and path in NODE_LINK_CHECK_SCRIPT_PATHS:
        argument = script_v2_constant(script.argument, "Script argument") if script.argument is not None else ""
        if any(part.partition("=")[0].strip().lower() == "policy" for part in argument.split("&")):
            raise UnverifiedScriptV2("NodeLinkCheck supplies its own policy; the module Policy adapter cannot override it safely")
        parts = [part for part in parts if not part.startswith("argument=")]
        # This trusted adapter adds a module argument; user source strings stay literal.
        argument = merge_query_argument(argument, "policy", surge_argument_placeholder("Policy"))
        parts.append("argument=" + json.dumps(argument, ensure_ascii=False))
    tag = script.properties.get("tag")
    name = script_v2_constant(tag, "Script tag") if tag is not None else None
    if name is not None and (not name.strip() or name != name.strip() or "=" in name or name.startswith(("#", ";", "//", "["))):
        raise UnverifiedScriptV2("Script tag cannot be represented safely as a Surge script name")
    if name is not None and script_name_has_inline_comment(name):
        raise UnverifiedScriptV2("Script tag contains a Surge inline-comment delimiter")
    if script.trigger == "generic" and path == WARP_PANEL_SCRIPT_PATH and name is not None:
        if problem := warp_script_name_problem(name):
            raise UnverifiedScriptV2(problem)
    return name, parts


def convert_script_line(
    line: str,
    output: list[str],
    report: list[dict[str, str]],
    file: str,
    argument_defaults: dict[str, str] | None = None,
    shared_argument_names: set[str] | None = None,
) -> None:
    argument_defaults = argument_defaults or {}
    shared_argument_names = shared_argument_names or set()
    match = re.match(r"^(http-request|http-response)\s+(\S+)(?:\s+(.*))?$", line)
    if match:
        script_type, pattern, props_text = match.groups()
        props = parse_properties(props_text)
        if not validate_script_properties(script_type, props_text, props, report, file, line):
            return
        prefix = script_enable_prefix(props, argument_defaults, shared_argument_names, report, file, line)
        name = props.get("tag") or f"{script_type} {len(output) + 1}"
        parts = [f"type={script_type}", f"pattern={format_script_pattern(pattern)}"]
        props.setdefault("timeout", LEGACY_HTTP_SCRIPT_TIMEOUT)

        for key in (
            "script-path",
            "requires-body",
            "binary-body-mode",
            "timeout",
            "engine",
            "max-size",
            "ability",
            "script-update-interval",
            "debug",
        ):
            if key in props:
                if key in ("requires-body", "binary-body-mode") and props[key] == "false":
                    continue
                parts.append(f"{key}={props[key]}")
        if props.get("argument"):
            parts.append(f"argument={convert_argument_value(props['argument'])}")

        output.append(f"{prefix}{name} = " + ", ".join(parts))
        return

    match = re.match(r"^cron\s+(\S+)(?:\s+(.*))?$", line)
    if match:
        cron, props_text = match.groups()
        cron = convert_placeholder(cron)
        props = parse_properties(props_text)
        if not validate_script_properties("cron", props_text, props, report, file, line):
            return
        prefix = script_enable_prefix(props, argument_defaults, shared_argument_names, report, file, line)
        name = props.get("tag") or f"cron {len(output) + 1}"
        parts = ["type=cron", f'cronexp="{cron}"']

        for key in ("script-path", "timeout", "engine", "wake-system", "script-update-interval", "debug"):
            if key in props:
                parts.append(f"{key}={props[key]}")
        if props.get("argument"):
            parts.append(f"argument={convert_argument_value(props['argument'])}")

        output.append(f"{prefix}{name} = " + ", ".join(parts))
        return

    match = re.match(r"^generic(?:\s+(.*))?$", line)
    if match:
        props_text = match.group(1)
        props = parse_properties(props_text)
        if not validate_script_properties("generic", props_text, props, report, file, line):
            return
        prefix = script_enable_prefix(props, argument_defaults, shared_argument_names, report, file, line)
        name = props.get("tag") or f"generic {len(output) + 1}"
        parts = ["type=generic"]
        for key in ("script-path", "timeout", "engine", "script-update-interval", "debug"):
            if key in props:
                parts.append(f"{key}={props[key]}")
        argument = props.get("argument", "")
        if unquote_property_value(props["script-path"]) in NODE_LINK_CHECK_SCRIPT_PATHS:
            argument = merge_query_argument(argument, "policy", "{Policy}")
        if argument:
            parts.append(f"argument={convert_argument_value(argument)}")
        output.append(f"{prefix}{name} = " + ", ".join(parts))
        return

    add_report(report, file, "unsupported-script", "Unsupported script line", line)


def convert_argument_lines(
    lines: list[str],
    report: list[dict[str, str]],
    file: str,
    toggle_defaults: dict[str, str] | None = None,
    used_names: set[str] | None = None,
) -> list[tuple[str, str]]:
    toggle_defaults = toggle_defaults or {}
    used_names = used_names or set()
    items: list[tuple[str, str]] = []
    source_names: dict[str, str] = {}
    for line in lines:
        name, value = split_first(line, "=")
        if not value:
            add_report(report, file, "argument-parse", "Unable to parse argument line", line)
            continue
        name = name.strip()
        if not name:
            add_report(report, file, "argument-parse", "Argument name is empty", line)
            continue
        converted_name = surge_argument_name(name)
        if converted_name in source_names:
            previous_name = source_names[converted_name]
            message = (
                f"Argument {name!r} is declared more than once."
                if previous_name == name
                else f"Argument names {previous_name!r} and {name!r} both normalize to {converted_name!r}."
            )
            add_report(
                report,
                file,
                "argument-name-collision",
                message,
                line,
            )
            continue
        source_names[converted_name] = name
        parts = split_top_level(value, ",")
        if len(parts) < 2:
            add_report(report, file, "argument-default", "Unable to find argument default value", line)
            continue
        if name not in used_names:
            add_report(
                report,
                file,
                "argument-unused-dropped",
                "Declared Loon argument is not referenced by any converted module line and was removed.",
                line,
            )
            continue
        default_value = toggle_defaults[name] if name in toggle_defaults else parts[1].strip()
        converted_default = unquote_property_value(default_value)
        if any(char in converted_default for char in ("\r", "\n")):
            add_report(
                report,
                file,
                "argument-default",
                "Surge module argument defaults cannot contain line breaks.",
                line,
            )
            continue
        items.append((converted_name, converted_default))
    return items


def surge_argument_default_requires_quotes(value: str) -> bool:
    # A leading literal quote would otherwise be consumed as Surge syntax.
    return "," in value or value.lstrip().startswith('"')


def format_surge_argument_default(value: str) -> str:
    if not surge_argument_default_requires_quotes(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def format_surge_arguments(items: list[tuple[str, str]]) -> str:
    return ",".join(
        f"{name}:{format_surge_argument_default(default)}" if default else name for name, default in items
    )


def script_uses_quoted_escapes(line: str) -> bool:
    # Quoted cron expressions predate the modern escaping syntax. Only
    # literal quotes/backslashes inside double-quoted property values need it;
    # regex escapes in unquoted patterns must not raise the minimum version.
    properties = SCRIPT_REQUIREMENT.sub("", line).partition(" = ")[2]
    for item in split_top_level(properties, ","):
        value = item.partition("=")[2].strip()
        if value.startswith('"') and value.endswith('"') and re.search(r'\\["\\]', value[1:-1]):
            return True
    return False


def surge_module_requirement(
    sections: OrderedDict[str, list[str]],
    argument_items: list[tuple[str, str]],
    *,
    uses_rule_proxy: bool = False,
    uses_remote_map: bool = False,
) -> str | None:
    if uses_remote_map:
        return SURGE_6_1_FEATURE_REQUIREMENT
    if (
        sections.get("IP Rewrite")
        or sections.get("Host")
        or any(re.match(r"^(?:tun-included-routes|ipv6-vif)\s*=", line) for line in sections["General"])
        or any(rule_matcher_types(line) & {"DOMAIN-WILDCARD", "PROCESS-NAME"} for line in sections["Rule"])
    ):
        return SURGE_5_23_FEATURE_REQUIREMENT
    has_jq_rewrite = any(
        re.match(r"^http-(?:request|response)-jq\s", line)
        for line in sections["Body Rewrite"]
    )
    has_modern_rule_feature = uses_rule_proxy or any(
        "pre-matching" in {part.strip().lower() for part in split_top_level(line, ",")[3:]}
        or "URL-REGEX" in rule_matcher_types(line)
        for line in sections["Rule"]
    )
    has_quoted_argument_default = any(surge_argument_default_requires_quotes(default) for _, default in argument_items)
    has_quoted_script_escape = any(script_uses_quoted_escapes(line) for line in sections["Script"])
    if has_jq_rewrite or has_modern_rule_feature or has_quoted_argument_default or has_quoted_script_escape:
        return SURGE_5_14_FEATURE_REQUIREMENT
    if (
        sections["Body Rewrite"]
        or sections["Map Local"]
        or argument_items
        or any("extended-matching" in line for line in sections["Rule"])
    ):
        return BASE_MODULE_FEATURE_REQUIREMENT
    return None


def safe_module_filename(name: str, seen: dict[str, int]) -> str:
    safe = "".join("_" if char in WINDOWS_INVALID_FILENAME_CHARS or ord(char) < 32 else char for char in name)
    if not safe.strip():
        safe = "module"
    safe = f"{safe}.sgmodule"

    if safe not in seen:
        seen[safe] = 1
        return safe

    stem = Path(safe).stem
    while True:
        seen[safe] += 1
        candidate = f"{stem}-{seen[safe]}.sgmodule"
        if candidate not in seen:
            seen[candidate] = 1
            return candidate


def parse_lpx(path: Path) -> tuple[OrderedDict[str, str], dict[str, list[str]]]:
    return parse_lpx_text(path.read_bytes().decode("utf-8"))


def parse_lpx_text(text: str) -> tuple[OrderedDict[str, str], dict[str, list[str]]]:
    metadata: OrderedDict[str, str] = OrderedDict()
    source_sections: dict[str, list[str]] = {}
    current_section: str | None = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue

        if line.startswith("#!"):
            key, value = split_first(line[2:], "=")
            key = key.strip()
            value = value.strip()
            if value:
                metadata[key] = value
            continue

        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1]
            source_sections.setdefault(current_section, [])
            continue

        if line.startswith("#") or line.startswith(";"):
            continue
        if current_section is not None:
            source_sections[current_section].append(line)

    return metadata, source_sections


def section_lines(source_sections: dict[str, list[str]], name: str) -> list[str]:
    if name in source_sections:
        return source_sections[name]
    lowered = name.lower()
    for section_name, lines in source_sections.items():
        if section_name.lower() == lowered:
            return lines
    return []


def has_section(source_sections: dict[str, list[str]], name: str) -> bool:
    return bool(section_lines(source_sections, name))


def report_unsupported_source_sections(
    source_sections: dict[str, list[str]],
    report: list[dict[str, str]],
    file: str,
) -> None:
    normalized_names: dict[str, str] = {}
    for section_name, lines in source_sections.items():
        normalized = section_name.lower()
        if normalized in normalized_names and lines:
            add_report(
                report,
                file,
                "unsupported-section",
                f"Duplicate Loon section names differ only by case: [{normalized_names[normalized]}] and [{section_name}]",
                f"[{section_name}]",
            )
            continue
        normalized_names[normalized] = section_name
        if normalized not in SUPPORTED_LOON_SECTIONS and lines:
            add_report(
                report,
                file,
                "unsupported-section",
                f"Unsupported non-empty Loon section: [{section_name}]",
                f"[{section_name}] {lines[0]}",
            )


def unsupported_module_rule_policies(source_sections: dict[str, list[str]]) -> list[tuple[str, str]]:
    unsupported: list[tuple[str, str]] = []
    for raw_line in section_lines(source_sections, "Rule"):
        line = strip_rule_inline_comment(raw_line)
        if not line or is_bare_domain_rule(line):
            continue
        if re.match(r"^\S+\s+\d{3}\s+.+$", line):
            continue

        parts = split_top_level(line, ",")
        if len(parts) < 3:
            continue
        rule_type = parts[0].strip().upper()
        policy = parts[2].strip().upper()
        if rule_type == "URL-REGEX" and policy in {"REJECT-DICT", "REJECT-IMG"}:
            continue
        if policy != "PROXY" and policy not in MODULE_RULE_POLICIES:
            unsupported.append((line, policy))
    return unsupported


def convert_system_metadata(
    value: str | None,
    report: list[dict[str, str]],
    file: str,
) -> str | None:
    if not value:
        return None

    targets: set[str] = set()
    unsupported: list[str] = []
    aliases = {
        "ios": "ios",
        "ipados": "ios",
        "mac": "mac",
        "macos": "mac",
        "watchos": None,
    }
    for raw_platform in value.split(","):
        platform = raw_platform.strip()
        if not platform:
            continue
        mapped = aliases.get(platform.lower(), "unsupported")
        if mapped == "unsupported":
            unsupported.append(platform)
        elif mapped:
            targets.add(mapped)

    if unsupported:
        add_report(
            report,
            file,
            "unsupported-system",
            "Unknown Loon system value(s) cannot be mapped to Surge: " + ", ".join(unsupported),
            f"#!system={value}",
        )
    if not targets and not unsupported:
        add_report(
            report,
            file,
            "unsupported-system",
            "The Loon system restriction has no supported Surge target (ios or mac).",
            f"#!system={value}",
        )
    if not targets:
        return None
    if targets == {"ios", "mac"}:
        return None
    return next(iter(targets))


def module_semantics_problem(sections: dict[str, list[str]]) -> tuple[str, str] | None:
    """Reject combinations whose runtime behavior cannot be preserved natively.

    This checks one generated module, before parameter substitution. It does
    not make claims about other modules or the user's main profile.
    """
    def parsed_lines(section: str) -> list[tuple[str, list[str]]]:
        parsed = []
        for line in sections.get(section, []):
            try:
                parsed.append((line, tokenize_surge_line(line)))
            except ValueError as exc:
                raise ValueError(f"[{section}] {line}: {exc}") from exc
        return parsed

    headers = parsed_lines("Header Rewrite")
    bodies = parsed_lines("Body Rewrite")
    urls = parsed_lines("URL Rewrite")
    for line, tokens in headers:
        if len(tokens) >= 4 and (tokens[3].lower() in FRAMING_HEADERS or "{{{" in tokens[3]):
            return (
                "Header Rewrite must not change Content-Length or Transfer-Encoding; "
                "dynamic header names cannot be verified either.", line,
            )

    url_changes = [(line, tokens) for line, tokens in urls if tokens and tokens[-1] == "header"]
    if len(url_changes) > 1:
        return (
            "Multiple URL header rewrites may chain in Loon, but Surge applies only the first match.",
            url_changes[1][0],
        )
    if url_changes:
        for line, tokens in headers + bodies:
            if tokens and tokens[0] in {"http-request", "http-request-jq"}:
                return (
                    "URL changes combined with request Header/Body Rewrite cannot preserve "
                    "arbitrary cross-line ordering in Surge.", line,
                )

    for script_line in sections.get("Script", []):
        if script_line.startswith("#"):
            continue
        props = parse_properties(script_line.partition("=")[2])
        kind = props.get("type")
        pattern_value = props.get("pattern", "")
        pattern = unquote_property_value(pattern_value)
        # Escaped quotes/backslashes in quoted profile values depend on the
        # profile parser version. Do not use an ambiguous spelling as proof.
        ambiguous_quoted_pattern = pattern_value.startswith(('"', "'")) and (
            '\\"' in pattern or "\\\\" in pattern or "\\'" in pattern
        )
        for body_line, tokens in bodies:
            if len(tokens) < 2 or tokens[0].removesuffix("-jq") != kind:
                continue
            if ambiguous_quoted_pattern or patterns_may_overlap(tokens[1], pattern):
                return (
                    "Body Rewrite and an HTTP script may match the same URL in the same phase. "
                    "Loon suppresses the script; Surge runs it on the rewritten body. "
                    f"URL disjointness could not be proven for Script: {script_line}", body_line,
                )
    return None


def convert_general_lines(lines: list[str], report: list[dict[str, str]], file: str) -> list[str]:
    values: OrderedDict[str, str | list[str]] = OrderedDict()
    seen: set[str] = set()
    for raw in lines:
        line = strip_rule_inline_comment(raw)
        if not line:
            continue
        key, separator, value = line.partition("=")
        key, value = key.strip().lower(), value.strip()
        if key == "ipv6-vif":
            if key in seen:
                add_report(report, file, "general-pass-through", f"Duplicate General key: {key}", raw)
                continue
            seen.add(key)
        try:
            if not separator:
                raise ValueError("General line requires key=value")
            if key in {"real-ip", "always-real-ip"} and value:
                entries = [item.strip() for item in value.split(",")]
                if not all(entries):
                    raise ValueError("real-ip requires non-empty list entries")
                previous = values.setdefault("always-real-ip", [])
                for entry in entries:
                    if entry not in previous:
                        previous.append(entry)
            elif key == "include-tun":
                networks: list[str] = []
                for item in value.split(","):
                    item = item.strip()
                    if not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", item):
                        raise ValueError("include-tun requires explicit IPv4 CIDR literals without argument binding")
                    network = str(ipaddress.IPv4Network(item, strict=False))
                    if network not in networks:
                        networks.append(network)
                previous = values.setdefault("tun-included-routes", [])
                for network in networks:
                    if network not in previous:
                        previous.append(network)
            elif key == "ipv6-vif":
                if value == "off":
                    values["ipv6-vif"] = "disabled"
                elif value in {"auto", "always"}:
                    add_report(report, file, "general-noop-skipped",
                               "Loon plugins only override IPv6 VIF with off; preserve the main profile for auto/always.", raw)
                else:
                    raise ValueError("Loon ipv6-vif must be off, auto, or always")
            else:
                raise ValueError("General key has no verified conversion")
        except ValueError as exc:
            add_report(report, file, "general-pass-through", str(exc), raw)
    return [f"{key} = " + ("%APPEND% " + ", ".join(value) if isinstance(value, list) else value)
            for key, value in values.items()]


def convert_ip_rewrite_lines(lines: list[str], report: list[dict[str, str]], file: str) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        line = strip_rule_inline_comment(raw)
        if not line:
            continue
        address, separator, action = line.partition("=")
        address, action = address.strip(), action.strip()
        try:
            if not separator or action not in {"reflect", "reject", "drop"}:
                raise ValueError("IP Rewrite requires IPv4 = reflect, reject, or drop")
            address = str(ipaddress.IPv4Address(address))
        except ValueError as exc:
            add_report(report, file, "unsupported-ip-rewrite", str(exc), raw)
            continue
        if address in seen:
            add_report(report, file, "ip-rewrite-duplicate-skipped", "Preserved the first action for this IPv4 address.", raw)
            continue
        seen.add(address)
        output.append(f"{address} = {action}")
    return output


def convert_host_lines(
    lines: list[str], report: list[dict[str, str]], exclusions: list[dict[str, str]], file: str,
) -> list[str]:
    mappings = []
    for raw in lines:
        line = strip_rule_inline_comment(raw)
        if not line:
            continue
        try:
            mappings.append(parse_host(line))
        except UnverifiedHost as exc:
            add_report(exclusions, file, "module-excluded", str(exc), raw)
        except ValueError as exc:
            add_report(report, file, "unsupported-host", str(exc), raw)
    try:
        check_host_set(mappings)
    except UnverifiedHost as exc:
        add_report(exclusions, file, "module-excluded", str(exc), "[Host]")
    return [mapping.surge_line() for mapping in mappings]


def script_urls(lines: list[str]) -> set[str]:
    paths = set()
    for line in lines:
        properties = parse_properties(SCRIPT_REQUIREMENT.sub("", line).partition(" = ")[2])
        if path := unquote_property_value(properties.get("script-path", "")):
            paths.add(path)
    return paths


def exclude_local_resource(report: list[dict[str, str]], file: str, resource: str) -> None:
    add_report(report, file, "module-excluded",
               "A required resource references a non-public host. No replacement URL was inferred.", resource)
    report[-1]["reason"] = "non-public-resource"


def convert_file(
    path: Path,
    output_root: Path,
    report: list[dict[str, str]],
    seen_files: dict[str, int],
    *,
    script_source_loader: Callable[[str], bytes] | None = None,
    jq_loader: Callable[[str], str] | None = None,
) -> dict[str, Any] | None:
    report_start = len(report)
    raw_source = path.read_bytes().decode("utf-8")
    source_text, repair_items = apply_reviewed_source_repairs(path.name, raw_source)
    report.extend(repair_items)
    if any(item["kind"] == "source-repair-blocked" for item in repair_items):
        return None
    metadata, source_sections = parse_lpx_text(source_text)
    report_unsupported_source_sections(source_sections, report, path.name)
    quality_items = inspect_source_quality(path.name, source_sections, source_text=source_text)
    report.extend(quality_items)
    if any(item["kind"] == "source-quality" for item in quality_items):
        return None
    unsupported_rules = unsupported_module_rule_policies(source_sections)

    sections: OrderedDict[str, list[str]] = OrderedDict((name, []) for name in SECTION_ORDER)
    argument_lines = section_lines(source_sections, "Argument")
    argument_defaults = collect_argument_defaults(argument_lines)
    proxy_argument = available_argument_name("ProxyPolicy", source_text, argument_defaults)
    uses_rule_proxy = False
    # Complete non-Script local diagnostics before any Script-derived exclusion.
    # Keep Rewrite eligibility decisions pending until all Script syntax is known.
    rewrite_exclusions: list[dict[str, str]] = []
    rule_exclusions: list[dict[str, str]] = []
    sections["General"] = convert_general_lines(section_lines(source_sections, "General"), report, path.name)
    sections["Host"] = convert_host_lines(section_lines(source_sections, "Host"), report, rule_exclusions, path.name)
    sections["IP Rewrite"] = convert_ip_rewrite_lines(section_lines(source_sections, "IP Rewrite"), report, path.name)
    for action in sections["IP Rewrite"]:
        if action.endswith(" = reflect"):
            add_report(rule_exclusions, path.name, "module-excluded",
                       "Surge ignores IP Rewrite reflect on recent releases. No equivalent packet action.", action)
            break
    if len(re.findall(r"(?im)^\s*\[IP Rewrite\]\s*$", source_text)) > 1:
        add_report(report, path.name, "unsupported-ip-rewrite", "Loon does not apply duplicate [IP Rewrite] sections.", "[IP Rewrite]")

    for raw_rule_line in section_lines(source_sections, "Rule"):
        line = strip_rule_inline_comment(raw_rule_line)
        if not line:
            continue

        rewrite_match = re.match(r"^(\S+)\s+(\d{3})\s+(.+)$", line)
        if rewrite_match:
            pattern, status_code, replacement = rewrite_match.groups()
            sections["URL Rewrite"].append(f"{pattern} {replacement.strip()} {status_code}")
            continue

        if is_bare_domain_rule(line):
            append_unique_rule(sections["Rule"], convert_rule_line(f"DOMAIN,{line},REJECT"))
            continue

        rule_parts = split_top_level(line, ",", keep_empty=True)
        if len(rule_parts) >= 3 and rule_parts[0].strip().upper() == "URL-REGEX":
            pattern = rule_parts[1].strip()
            if len(pattern) >= 2 and pattern[0] == pattern[-1] and pattern[0] in ("'", '"'):
                pattern = pattern[1:-1]
            policy = rule_parts[2].strip().upper()
            if policy in {"REJECT-DICT", "REJECT-IMG"} and (not pattern or len(rule_parts) != 3):
                add_report(report, path.name, "unsupported-rule", "URL-REGEX mock requires exactly a pattern and policy", line)
                continue
            if policy == "REJECT-DICT":
                sections["Map Local"].append(f'{pattern} data-type=text data="{{}}" status-code=200 header="Content-Type:application/json"')
                continue
            if policy == "REJECT-IMG":
                sections["Map Local"].append(f"{pattern} data-type=tiny-gif status-code=200")
                continue

        try:
            sections["Rule"].append(convert_rule_line(line, proxy_argument=proxy_argument))
            if rule_parts[2].upper() == "PROXY":
                uses_rule_proxy = True
        except UnverifiedRule as exc:
            add_report(rule_exclusions, path.name, "module-excluded", str(exc), line)
        except RuleConversionError as exc:
            add_report(report, path.name, "unsupported-rule", str(exc), line)

    rewrite_preflight_sections: OrderedDict[str, list[str]] = OrderedDict((name, []) for name in SECTION_ORDER)
    rewrite_preflight_report: list[dict[str, str]] = []
    for line in section_lines(source_sections, "Rewrite"):
        try:
            regex_flag_reason = convert_rewrite_line(line, rewrite_preflight_sections, rewrite_preflight_report, path.name, set(argument_defaults), jq_loader=lambda _: ".")
        except (JsonRewriteError, JQProgramError) as exc:
            add_report(rewrite_preflight_report, path.name, "unsupported-rewrite", str(exc), line)
            continue
        if regex_flag_reason:
            add_report(
                rewrite_exclusions,
                path.name,
                "module-excluded",
                "Module was excluded from Surge output because Rewrite V2 has no verified Surge equivalent "
                f"that preserves the source semantics: {regex_flag_reason}.",
                line,
            )

    rewrite_preflight_fatal = fatal_report_items(rewrite_preflight_report)
    report.extend(rewrite_preflight_fatal)
    invalid_rewrite_lines = {item["line"] for item in rewrite_preflight_fatal}

    for line in section_lines(source_sections, "MitM"):
        match = re.match(r"^hostname\s*=\s*(.+)$", line, flags=re.IGNORECASE)
        if match:
            hostnames = clean_hostname_list(match.group(1))
            if hostnames:
                sections["MITM"].append(f"hostname = %APPEND% {hostnames}")
        else:
            add_report(report, path.name, "mitm-unsupported", "Unsupported MitM line", line)

    surge_system = convert_system_metadata(metadata.get("system"), report, path.name)
    if surge_system != "mac" and any("PROCESS-NAME" in rule_matcher_types(line) for line in sections["Rule"]):
        add_report(rule_exclusions, path.name, "module-excluded",
                   "PROCESS-NAME conversion requires an explicitly macOS-only plugin; mobile logical-rule skipping is not equivalent.", "[Rule]")
    argument_preflight: list[dict[str, str]] = []
    convert_argument_lines(argument_lines, argument_preflight, path.name, used_names=set(argument_defaults))
    argument_fatal = fatal_report_items(argument_preflight)
    if argument_fatal:
        report.extend(argument_fatal)
        return None

    script_lines = section_lines(source_sections, "Script")
    legacy_script_lines = [line for line in script_lines if not is_script_v2_line(line)]
    shared_enable_argument_names = collect_enable_argument_names(script_lines) & collect_script_argument_names(script_lines)
    # Validate legacy syntax before any supported-but-unrepresentable V2/generic
    # exclusion. An early exclusion must not downgrade malformed source to green.
    preflight_report: list[dict[str, str]] = []
    for line in legacy_script_lines:
        convert_script_line(line, [], preflight_report, path.name, argument_defaults, shared_enable_argument_names)
    preflight_fatal = fatal_report_items(preflight_report)
    if preflight_fatal:
        report.extend(preflight_fatal)
        return None
    script_context = build_script_v2_context(
        argument_lines, script_lines,
        (line for section, lines in source_sections.items() if section.lower() not in {"argument", "script"} for line in lines),
    )
    adapted_scripts = {}
    prepared_scripts: dict[int, tuple[V2Script, str | None, list[str]]] = {}
    unverified_scripts: list[tuple[str, str]] = []
    invalid_scripts = False
    for script_index, line in enumerate(script_lines, start=1):
        if not is_script_v2_line(line):
            continue
        try:
            script = parse_script_v2_line(line)
            if script.trigger == "generic":
                generic_path = script_v2_constant(script.path, "Script path")
                if generic_path == WARP_PANEL_SCRIPT_PATH and (
                    isinstance(script.properties.get("enable"), V2Variable) or script.properties.get("enable") is False
                ):
                    raise UnverifiedScriptV2("WARP Panel adaptation requires an enabled script; dynamic or disabled Panel/Script linkage is not verified")
                if generic_path in NODE_LINK_CHECK_SCRIPT_PATHS and any(
                    surge_argument_name(name) == "Policy" for name in argument_defaults
                ):
                    raise UnverifiedScriptV2("NodeLinkCheck injected Policy argument collides with an existing source declaration")
            adapted = plan_script_v2(script, script_context)
            name, parts = prepare_script_v2(adapted.script)
            parts = adapted.preview_parts(parts)
            adapted_scripts[script_index] = adapted
            name = name or f"{script.trigger} {script_index}"
            prepared_scripts[script_index] = (script, name, parts)
        except (UnverifiedScriptV2, UnverifiedScriptArgument) as exc:
            unverified_scripts.append((line, str(exc)))
        except RewriteV2Error as exc:
            add_report(report, path.name, "unsupported-script", f"Invalid Script V2: {exc}", line)
            invalid_scripts = True
    if invalid_scripts:
        return None
    if fatal_report_items(report[report_start:]) and (script_lines or unsupported_rules or rewrite_exclusions or rule_exclusions):
        return None
    if unsupported_rules:
        policies = ", ".join(dict.fromkeys(policy for _, policy in unsupported_rules))
        add_report(
            report,
            path.name,
            "module-excluded",
            f"No verified Surge mapping for Loon rule policies: {policies}.",
            unsupported_rules[0][0],
        )
        return None
    if rule_exclusions:
        report.append(rule_exclusions[0])
        return None
    if rewrite_exclusions:
        report.append(rewrite_exclusions[0])
        return None
    if unverified_scripts:
        line, reason = unverified_scripts[0]
        add_report(report, path.name, "module-excluded", f"Module was excluded from Surge output: Script V2 {reason}.", line)
        return None
    generic_scripts = generic_script_properties(legacy_script_lines)
    for script_index, (script, name, parts) in prepared_scripts.items():
        if script.trigger == "generic":
            props = OrderedDict((part.partition("=")[0], part.partition("=")[2]) for part in parts)
            props["tag"] = name or "generic"
            generic_scripts.append((script_lines[script_index - 1], props))
    generic_paths = {
        unquote_property_value(props.get("script-path", ""))
        for _, props in generic_scripts
        if props.get("script-path")
    }
    unverified_generic = unverified_generic_scripts(legacy_script_lines)
    if unverified_generic:
        paths = ", ".join(dict.fromkeys(item[1] for item in unverified_generic))
        add_report(
            report,
            path.name,
            "module-excluded",
            "Module was excluded from Surge output because generic script compatibility is not verified: "
            + paths
            + ". Loon generic scripts may depend on selected-node context that Surge does not provide.",
            unverified_generic[0][0],
        )
        return None

    warp_entries = [(line, props) for line, props in generic_scripts
                    if unquote_property_value(props.get("script-path", "")) == WARP_PANEL_SCRIPT_PATH]
    if warp_entries:
        if len(warp_entries) != 1:
            add_report(report, path.name, "module-excluded",
                       "Module was excluded because multiple WARP generic entries require independently verified Panel mappings.", warp_entries[0][0])
            return None
        warp_line, warp_props = warp_entries[0]
        warp_enable = warp_props.get("enable")
        if warp_enable is not None and (
            enable_argument_name(warp_enable) is not None or surge_toggle_default(warp_enable) == "#"
        ):
            add_report(report, path.name, "module-excluded",
                       "Module was excluded because WARP Panel adaptation requires an enabled script; "
                       "dynamic or disabled Panel/Script linkage is not verified.", warp_line)
            return None
        # Check Panel identity locally before Object-source verification. For V2
        # only names are needed, so no unverified Object argument is rendered.
        # Legacy conversion is local and preserves its position-based names.
        reference_lines: list[str] = []
        for script_index, line in enumerate(script_lines, start=1):
            if script_index in prepared_scripts:
                reference_lines.append(f"{prepared_scripts[script_index][1]} = ")
            else:
                convert_script_line(line, reference_lines, [], path.name, argument_defaults, shared_enable_argument_names)
        # Legacy tag is optional. Use the same positional name actually emitted
        # in this mixed legacy/V2 sequence, rather than inventing a Panel name.
        script_name = warp_props.get("tag") or surge_script_reference_name(
            reference_lines[script_lines.index(warp_line)]
        )
        if problem := warp_script_name_problem(script_name):
            add_report(report, path.name, "module-excluded",
                       "Module was excluded because " + problem + ".", warp_line)
            return None
        if sum(surge_script_reference_name(line) == script_name for line in reference_lines) != 1:
            add_report(report, path.name, "module-excluded",
                       "Module was excluded because the WARP Panel reference does not identify exactly one Script after enable-prefix expansion.", warp_line)
            return None

    # Combine every local Rewrite shape (including unknown remote JQ) with the
    # actual planned Script types, patterns and enable prefixes before fetching.
    # Unknown remote JQ is conservatively treated as an active body rewrite even
    # if a future download could be empty. Inline empty JQ remains a known no-op.
    semantic_preview: OrderedDict[str, list[str]] = OrderedDict(
        (name, list(sections[name]) + list(rewrite_preflight_sections[name])) for name in SECTION_ORDER
    )
    for script_index, line in enumerate(script_lines, start=1):
        if script_index in prepared_scripts:
            script, name, parts = prepared_scripts[script_index]
            adapted = adapted_scripts[script_index]
            prefix = adapted.enable_prefix if adapted.enable_prefix is not None else ("#" if script.properties.get("enable") is False else "")
            semantic_preview["Script"].append(f"{prefix}{name} = " + ", ".join(parts))
        else:
            convert_script_line(line, semantic_preview["Script"], [], path.name, argument_defaults, shared_enable_argument_names)
    try:
        preflight_problem = module_semantics_problem(semantic_preview)
    except ValueError as exc:
        add_report(report, path.name, "unsupported-rewrite", "Cannot check local rewrite preview", str(exc))
        return None
    if preflight_problem:
        message, converted_line = preflight_problem
        add_report(report, path.name, "module-excluded", "Module was excluded from Surge output: " + message, converted_line)
        return None

    urls = script_urls(semantic_preview["Script"])
    unavailable = sorted(urls & UNAVAILABLE_SCRIPT_URLS)
    if unavailable:
        if fatal_report_items(report[report_start:]):
            return None
        add_report(report, path.name, "module-excluded",
                   "A required script is known to return HTTP 404 or HTML. Raw Loon source is retained.",
                   ", ".join(unavailable))
        report[-1]["reason"] = "unavailable-remote-script"
        return None

    # Check only resource destinations. The matcher itself may intentionally
    # target local traffic. Never let an exclusion suppress a malformed source.
    if not fatal_report_items(report[report_start:]):
        try:
            if any(has_local_link(url) for url in urls):
                exclude_local_resource(report, path.name, "Script path")
                return None
            for line in semantic_preview["Map Local"]:
                if map_local_has_local_link(map_local_options(line)):
                    exclude_local_resource(report, path.name, "Map Local data")
                    return None
        except ValueError as exc:
            add_report(report, path.name, "unsupported-rewrite", str(exc), "Map Local")
            return None

    # Inert JQ is never emitted. Resolve actual resources only after local
    # combined eligibility succeeds; Object verification and final checks follow.
    for line in section_lines(source_sections, "Rewrite"):
        if line in invalid_rewrite_lines:
            continue
        try:
            convert_rewrite_line(line, sections, report, path.name, set(argument_defaults), jq_loader=jq_loader)
        except (JsonRewriteError, JQProgramError) as exc:
            add_report(report, path.name, "unsupported-rewrite", str(exc), line)

    if NODE_LINK_CHECK_SCRIPT_PATHS & generic_paths:
        metadata["desc"] = (
            "Checks the proxy chain for a Surge policy using Sub-Store node data. "
            "Configure Policy when installing; default: PROXY."
        )
        metadata.pop("openUrl", None)
        node_link_line = next(
            line
            for line, props in generic_scripts
            if unquote_property_value(props.get("script-path", "")) in NODE_LINK_CHECK_SCRIPT_PATHS
        )
        add_report(
            report,
            path.name,
            "generic-script-adapted",
            "Added a Surge Policy module argument and passed it to NodeLinkCheck as $argument.policy; default is PROXY.",
            node_link_line,
        )

    if WARP_PANEL_SCRIPT_PATH in generic_paths:
        metadata["desc"] = "Displays WARP details for the current Surge route in an information panel."
        sections["Panel"].append(
            f'{script_name} = title={json.dumps(script_name, ensure_ascii=False)}, '
            'content="Refresh to query the current Surge route.", style=info, '
            f"script-name={script_name}"
        )
        add_report(
            report,
            path.name,
            "generic-script-adapted",
            "Added a Surge information Panel linked to the verified WARP generic script.",
            warp_line,
        )

    pending_object_reports: list[dict[str, str]] = []
    for script_index, line in enumerate(script_lines, start=1):
        if script_index in prepared_scripts:
            script, name, parts = prepared_scripts[script_index]
            adapted = adapted_scripts[script_index]
            prefix = adapted.enable_prefix if adapted.enable_prefix is not None else ("#" if script.properties.get("enable") is False else "")
            if adapted.argument_codec:
                add_report(pending_object_reports, path.name, "script-object-adapted",
                           f"Used reviewed {adapted.argument_codec} String decoder for typed Object parameters; source SHA-256={adapted.source_sha256}. Remote URL remains mutable after publication.", line)
            if adapted.cron_override is not None:
                add_report(report, path.name, "script-dynamic-cron-adapted",
                           "Mapped a validated String Cron declaration to a Surge module parameter; use only a valid five/six-field numeric Cron value.", line)
            if adapted.enable_prefix is not None:
                add_report(report, path.name, "script-enable-toggle-emitted",
                           "Mapped a Boolean switch used only for enable to a Surge line-prefix toggle (# or empty).", line)
            name = name or f"{script.trigger} {len(sections['Script']) + 1}"
            rendered = f"{prefix}{name} = " + ", ".join(parts)
            if adapted.line_switch:
                key = surge_argument_placeholder(adapted.line_switch)
                rendered += f" #!REQUIREMENT ('{key}'=='true')"
                add_report(report, path.name, "script-enable-requirement",
                           f"Bound the Script line requirement to Boolean {adapted.line_switch}.", line)
            sections["Script"].append(rendered)
            if "img_url" in script.properties:
                add_report(report, path.name, "script-property-corrected", "Dropped Script V2 img_url display metadata.", line)
        else:
            convert_script_line(line, sections["Script"], report, path.name, argument_defaults, shared_enable_argument_names)

    if WARP_PANEL_SCRIPT_PATH in generic_paths:
        linked_count = sum(surge_script_reference_name(line) == script_name for line in sections["Script"])
        if linked_count != 1:
            add_report(report, path.name, "module-excluded",
                       "Module was excluded because the WARP Panel reference does not identify exactly one Script after enable-prefix expansion.", warp_line)
            return None

    try:
        problem = module_semantics_problem(sections)
    except ValueError as exc:
        add_report(report, path.name, "unsupported-rewrite", "Cannot check generated rewrite syntax", str(exc))
        return None
    if problem:
        message, converted_line = problem
        add_report(
            report, path.name, "module-excluded",
            "Module was excluded from Surge output: " + message, converted_line,
        )
        return None

    toggle_defaults = collect_enable_toggle_defaults(script_lines, argument_defaults, shared_enable_argument_names)
    for adapted in adapted_scripts.values():
        toggle_defaults.update(adapted.toggle_defaults)
    # Use parsed V2 references, not text inside raw/escaped literals. Legacy
    # references remain conservative; emitted placeholders add enable/Object use.
    used_argument_names: set[str] = set(script_context.non_enable_names)
    # V2 Object syntax ends in "${last}}", which the legacy brace regex
    # intentionally excludes. Resolve usage from actual emitted placeholders too.
    emitted_text = "\n".join(line for lines in sections.values() for line in lines)
    used_argument_names.update(name for name in argument_defaults if surge_argument_placeholder(name) in emitted_text)
    argument_items = convert_argument_lines(
        argument_lines,
        report,
        path.name,
        toggle_defaults,
        used_argument_names,
    )
    if NODE_LINK_CHECK_SCRIPT_PATHS & generic_paths and "Policy" not in argument_defaults:
        argument_items.append(("Policy", "PROXY"))
    if uses_rule_proxy:
        argument_items.append((proxy_argument, "PROXY"))
    argument_help = []
    line_switches = [plan.line_switch for plan in adapted_scripts.values() if plan.line_switch]
    if line_switches:
        argument_help.append("、".join(dict.fromkeys(line_switches)) + " 使用 true 开启、false 关闭。")
    if uses_rule_proxy:
        argument_help.append(f"将 {proxy_argument} 设为 Surge 主配置中已有的代理或策略组名称。")
    interval_name = None
    for index, line in enumerate(sections["Map Local"]):
        try:
            remote = map_local_url(line)
        except ValueError as exc:
            add_report(report, path.name, "unsupported-rewrite", str(exc), line)
            continue
        if remote:
            if interval_name is None:
                interval_name = available_argument_name("MapLocalInterval", source_text, argument_defaults)
                argument_items.append((interval_name, "86400"))
                argument_help.append(f"{interval_name} 为远程文件刷新间隔（秒），0 使用默认的 24 小时，-1 关闭自动刷新。")
            sections["Map Local"][index] = line + " update-interval=" + surge_argument_placeholder(interval_name)

    output: list[str] = []
    shared_http_names = sorted(name for name, count in Counter(
        surge_script_reference_name(line) for line in sections["Script"]
        if parse_properties(line.partition(" = ")[2]).get("type") in {"http-request", "http-response"}
    ).items() if count > 1)
    if shared_http_names and not fatal_report_items(report[report_start:]):
        add_report(report, path.name, "script-http-name-shared",
                   "Preserved repeated explicit HTTP Script names and source order. Surge documents "
                   "line-based first-match selection, not a global name-uniqueness rule; repeated-name "
                   "runtime behavior has not been device-tested. Names are observable via $script.name.",
                   ", ".join(shared_http_names))
    if not any(sections.values()) and not fatal_report_items(report[report_start:]):
        add_report(report, path.name, "module-excluded",
                   "Module was excluded because supported no-op conversion leaves no effective Surge sections.", "")
        return None

    # All deterministic local conversion and eligibility checks above must run
    # before remote verification. The sections so far are memory-only previews;
    # no Object candidate may reach a file write without current source hashes.
    kelee_urls = sorted(url for url in urls if url.startswith((HUB_JS, LEGACY_JS)))
    has_object_plan = any(adapted.argument_override is not None for adapted in adapted_scripts.values())
    if (has_object_plan or kelee_urls) and fatal_report_items(report[report_start:]):
        return None
    load_script = cache(script_source_loader or fetch_script_source)
    for script_index, adapted in adapted_scripts.items():
        try:
            verified = verify_script_v2_source(adapted, source_loader=load_script)
            _, _, preview_parts = prepared_scripts[script_index]
            if verified.apply_parts(preview_parts) != preview_parts:
                raise ScriptSourceVerificationError("verified Script plan differs from its local preview")
            adapted_scripts[script_index] = verified
        except ScriptSourceVerificationError as exc:
            add_report(report, path.name, "script-verification", str(exc), script_lines[script_index - 1])
            invalid_scripts = True
    if invalid_scripts:
        return None

    # Use the same bytes as the Object verification. Never silently remove a
    # module on a transient download error, changed pin, or an HTML error page.
    for url in kelee_urls:
        try:
            data = load_script(url)
            if url in NODE_LINK_CHECK_SCRIPT_PATHS and hashlib.sha256(data).hexdigest() != NODE_LINK_CHECK_SHA256:
                raise ValueError("NodeLinkCheck source differs from the reviewed version")
            source = checked_script_text(data)
        except Exception as exc:
            add_report(report, path.name, "script-verification", f"Cannot check Kelee script: {exc}", url)
            return None
        if has_local_link(source, allow_loopback=True):
            exclude_local_resource(report, path.name, url)
            report[-1]["script_sha256"] = hashlib.sha256(data).hexdigest()
            return None
    report.extend(pending_object_reports)

    removed_links = []
    for key in ("author", "homepage", "openUrl", "open", "icon"):
        if key in metadata:
            value = safe_metadata_value(key, metadata[key])
            if value != metadata[key]:
                removed_links.append(key)
                if value:
                    metadata[key] = value
                else:
                    del metadata[key]
    if removed_links:
        add_report(report, path.name, "metadata-link-removed",
                   "Omitted non-public metadata links from Surge output.", ", ".join(removed_links))

    for key in ("name", "desc", "author", "icon"):
        if key in metadata:
            output.append(f"#!{key}={metadata[key]}")
    output.append("#!category=iKeLee")
    for key in ("openUrl", "open", "tag", "system_version", "loon_version", "homepage", "date"):
        if key in metadata:
            output.append(f"#!{key}={metadata[key]}")
    if surge_system:
        output.append(f"#!system={surge_system}")
    requirement = surge_module_requirement(
        sections, argument_items, uses_rule_proxy=uses_rule_proxy, uses_remote_map=interval_name is not None,
    )
    if requirement:
        output.append(f"#!requirement={requirement}")

    if argument_items:
        output.append("#!arguments=" + format_surge_arguments(argument_items))
    if argument_help:
        output.append("#!arguments-desc=" + r"\n".join(argument_help))

    for section_name in SECTION_ORDER:
        lines = sections[section_name]
        if lines:
            output.append("")
            output.append(f"[{section_name}]")
            output.extend(lines)
    output.append("")

    module_name = metadata.get("name") or path.stem
    target_name = safe_module_filename(module_name, seen_files)
    (output_root / target_name).write_text("\n".join(output), encoding="utf-8", newline="\n")

    return {
        "source": path.name,
        "output": target_name,
        "name": module_name,
        "sections": [name for name, lines in sections.items() if lines],
    }


def convert_kelee_to_surge(
    input_dir: str, output_dir: str, report_path: str, *, require_jq: bool = False,
) -> None:
    root = Path.cwd().resolve()
    input_root = root / input_dir
    output_root, report_full_path, manifest_full_path = conversion_paths(root, input_dir, output_dir, report_path)
    files = sorted(input_root.glob("*.lpx"), key=lambda item: item.name)
    if not files:
        raise RuntimeError(f"No Loon plugins in {input_root}, refusing to replace published modules")

    temp_root = Path(tempfile.mkdtemp(prefix="loon_to_surge_convert_"))
    temp_output_root = temp_root / "modules"
    temp_report_dir = temp_root / "report"
    temp_report_full_path = temp_report_dir / "convert-report.json"
    temp_manifest_path = temp_report_dir / "modules.index.json"
    temp_output_root.mkdir(parents=True, exist_ok=True)
    temp_report_dir.mkdir(parents=True, exist_ok=True)

    try:
        report: list[dict[str, str]] = []
        manifest: list[dict[str, Any]] = []
        seen_files: dict[str, int] = {}
        # Share downloads only within this conversion. A later invocation must
        # verify fresh bytes from mutable URLs, including after a failed run.
        script_source_loader = cache(fetch_script_source)
        jq_loader = cache(fetch_jq_path)

        for file_path in files:
            converted = convert_file(file_path, temp_output_root, report, seen_files,
                                     script_source_loader=script_source_loader, jq_loader=jq_loader)
            if converted is not None:
                manifest.append(converted)

        fatal_items = fatal_report_items(report)
        if fatal_items:
            raise RuntimeError(fatal_report_message(fatal_items))

        temp_manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=4), encoding="utf-8", newline="\n")
        summary = {
            "generated_at": "",
            "input_dir": input_dir,
            "output_dir": output_dir,
            "total": len(files),
            "converted": len(manifest),
            "excluded": len(files) - len(manifest),
            "warnings": len(report),
            "items": report,
        }
        modules_unchanged = tree_contents_match(temp_output_root, output_root, {"modules.index.json", "convert-report.json"})
        manifest_unchanged = file_contents_match(temp_manifest_path, manifest_full_path)
        report_unchanged = json_payload_matches(report_full_path, summary, "generated_at")
        if modules_unchanged and manifest_unchanged and report_unchanged:
            summary["generated_at"] = previous_timestamp(report_full_path, "generated_at") or timestamp()
        else:
            summary["generated_at"] = timestamp()
        temp_report_full_path.write_text(json.dumps(summary, ensure_ascii=False, indent=4), encoding="utf-8", newline="\n")

        # Validate staged bytes before changing the last-known-good output tree.
        # A runtime import avoids the validator/converter module dependency cycle.
        try:
            from validate_surge_modules import validate_surge_modules
        except ModuleNotFoundError:
            from scripts.validate_surge_modules import validate_surge_modules
        validate_surge_modules(str(input_root), str(temp_output_root), str(temp_report_full_path), require_jq=require_jq)

        publish_tree(temp_output_root, output_root, (
            (temp_manifest_path, manifest_full_path),
            (temp_report_full_path, report_full_path),
        ))

        print(f"Converted {len(manifest)} of {len(files)} modules.")
        print(f"Excluded: {len(files) - len(manifest)}")
        print(f"Output: {output_root}")
        print(f"Manifest: {manifest_full_path}")
        print(f"Report: {report_full_path}")
        print(f"Warnings: {len(report)}")
    finally:
        if temp_root.exists():
            shutil.rmtree(temp_root)


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert Kelee Loon modules to Surge modules.")
    parser.add_argument("--input-dir", default="Loon")
    parser.add_argument("--output-dir", default="Surge")
    parser.add_argument("--report-path", default="Surge/convert-report.json")
    parser.add_argument("--require-jq", action="store_true")
    args = parser.parse_args()
    convert_kelee_to_surge(args.input_dir, args.output_dir, args.report_path, require_jq=args.require_jq)


if __name__ == "__main__":
    main()
