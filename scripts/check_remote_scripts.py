"""Download and inspect remote scripts and Map Local files without executing them."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import time
from typing import Any
import urllib.error
import urllib.request

try:
    from convert_kelee_to_surge import LOON_USER_AGENT, parse_properties, unquote_property_value
    from surge_syntax import SCRIPT_REQUIREMENT, map_local_url
except ModuleNotFoundError:
    from scripts.convert_kelee_to_surge import LOON_USER_AGENT, parse_properties, unquote_property_value
    from scripts.surge_syntax import SCRIPT_REQUIREMENT, map_local_url


MAX_SCRIPT_BYTES = 8 * 1024 * 1024
MAX_MAP_LOCAL_BYTES = 15 * 1024 * 1024
References = dict[str, list[dict[str, Any]]]


def collect_resource_urls(surge_dir: Path) -> tuple[References, References]:
    references: References = {}
    files: References = {}
    for path in sorted(surge_dir.glob("*.sgmodule")):
        section = ""
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if re.fullmatch(r"\[[^\]]+\]", line):
                section = line[1:-1]
                continue
            if not line or line.startswith((";", "//")):
                continue
            if section == "Map Local" and not line.startswith("#"):
                if url := map_local_url(line):
                    files.setdefault(url, []).append({"module": path.name, "line": number})
            if section != "Script":
                continue
            # Include disabled scripts: users can enable them after import.
            if line.startswith("#"):
                line = line[1:].lstrip()
            _, separator, properties = SCRIPT_REQUIREMENT.sub("", line).partition("=")
            if not separator:
                continue
            props = parse_properties(properties)
            url = unquote_property_value(props.get("script-path", ""))
            if re.match(r"^https?://", url):
                references.setdefault(url, []).append({
                    "module": path.name, "line": number, "type": props.get("type", ""),
                })
    return dict(sorted(references.items())), dict(sorted(files.items()))


def collect_script_urls(surge_dir: Path) -> References:
    return collect_resource_urls(surge_dir)[0]


def member_pattern(root: str, *members: str) -> re.Pattern[str]:
    pattern = r"(?<![\w$])" + re.escape(root)
    for member in members:
        escaped = re.escape(member)
        pattern += rf'''(?:\s*\.\s*{escaped}\b|\s*\[\s*["']{escaped}["']\s*\])'''
    return re.compile(pattern)


API_PATTERNS = {
    "$utils.gzip": member_pattern("$utils", "gzip"),
    "$crypto.aes": member_pattern("$crypto", "aes"),
    "$dns.query": member_pattern("$dns", "query"),
}
PLATFORM_MARKERS = {
    "$loon": re.compile(r"(?<![\w$])\$loon\b"),
    "$environment.surge-version": member_pattern("$environment", "surge-version"),
    "$environment.surge-build": member_pattern("$environment", "surge-build"),
}


# Lexical hints only. Skip ordinary comments and strings, never execute JS.
# Braces track the response object even if status is not the first property.
DONE_TOKENS = re.compile(r"""
    # In expression position consume a regex literal (including slash escapes
    # and character classes) before its closing delimiter can start a comment.
    (?:\A|(?<=[=(:,;\[!?&|>])|(?<=\breturn)|(?<=\bthrow)|(?<=\bcase))\s*
      /(?![*/])(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n]++)*\]|[^/\\\[\r\n]++)+/[a-z]*
    | (?<!\\)//[^\r\n]* | /\*.*?(?:\*/|\Z)
    | (?<![\w$.])\$done\s*\(\s*(?:(?P<empty>\))|(?P<result>\{))
    | (?<![\w$.])(?:response|"response"|'response')\s*:\s*(?P<mock>\{)
    | (?<![\w$.])(?:status|"status"|'status')\s*:\s*
      (?P<status>["'](?:HTTP/\d+(?:\.\d+)?\s+)?\d{3}(?:\s+[^"'\r\n]*)?["'])
    | (?P<brace>[{}])
    | "(?:[^"\\]++|\\.)*" | '(?:[^'\\]++|\\.)*' | `(?:[^`\\]++|\\.)*`
""", re.VERBOSE | re.DOTALL)


def done_hints(source: str, script_types: frozenset[str]) -> list[dict[str, Any]]:
    if not script_types.intersection({"http-request", "http-response"}) or "$done" not in source:
        return []
    hits = []
    line = 1
    previous = 0
    objects: list[str | None] = [None]
    for token in DONE_TOKENS.finditer(source):
        if token["result"]:
            objects.append("http-response")
        elif token["mock"]:
            objects.append("http-request" if objects[-1] == "http-response" else None)
        elif token["brace"] == "{":
            objects.append(None)
        elif token["brace"] == "}" and len(objects) > 1:
            objects.pop()
        elif token["status"] or token["empty"]:
            phase = "http-request" if token["empty"] else objects[-1]
            if phase not in script_types:
                continue
            line += source.count("\n", previous, token.start())
            previous = token.start()
            hits.append({
                "api": "$done-empty-request" if token["empty"] else "$done-string-status",
                "type": phase,
                "line": line,
                "context": source[token.start():token.start() + 100].replace("\n", " "),
            })
    return hits


def inspect_source(source: str, *, script_types: frozenset[str] = frozenset()) -> dict[str, Any]:
    hits = done_hints(source, script_types)
    for api, pattern in API_PATTERNS.items():
        for match in pattern.finditer(source):
            hits.append({
                "api": api,
                "line": source.count("\n", 0, match.start()) + 1,
                "context": source[max(0, match.start() - 100):match.end() + 100].replace("\n", " "),
            })
    return {
        "api_hits": sorted(hits, key=lambda item: (item["line"], item["api"])),
        "platform_markers": [label for label, pattern in PLATFORM_MARKERS.items() if pattern.search(source)],
    }


def download_script(url: str, timeout: float, user_agent: str, *, limit: int = MAX_SCRIPT_BYTES) -> tuple[bytes, str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise ValueError(f"Remote resource exceeds {limit} bytes")
                return data, response.geturl(), response.headers.get_content_type()
        except urllib.error.HTTPError as exc:
            retry = attempt == 0 and (exc.code == 429 or 500 <= exc.code <= 599)
            exc.close()
            if not retry:
                raise
        except (urllib.error.URLError, TimeoutError, HTTPException):
            if attempt:
                raise
        time.sleep(1)
    raise AssertionError("Unreachable retry state")


def audit_script(url: str, references: list[dict[str, Any]], timeout: float, user_agent: str) -> dict[str, Any]:
    result: dict[str, Any] = {"url": url, "references": references}
    try:
        data, final_url, content_type = download_script(url, timeout, user_agent)
        result.update({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                       "final_url": final_url, "content_type": content_type})
        source = data.decode("utf-8-sig")
        if not source.strip() or content_type == "text/html" or re.match(r"\s*(?:<!doctype html|<html)\b", source, re.I):
            result.update({"status": "download-failed", "error": "Expected JavaScript; received empty content or HTML"})
        else:
            inspection = inspect_source(source, script_types=frozenset(r.get("type", "") for r in references))
            result.update(inspection)
            result["status"] = "needs-review" if inspection["api_hits"] else "ok"
    except (OSError, ValueError, HTTPException) as exc:
        result.update({"status": "download-failed", "error": f"{type(exc).__name__}: {exc}"})
    return result


def audit_map_file(url: str, references: list[dict[str, Any]], timeout: float, user_agent: str) -> dict[str, Any]:
    result: dict[str, Any] = {"url": url, "references": references}
    try:
        data, final_url, content_type = download_script(url, timeout, user_agent, limit=MAX_MAP_LOCAL_BYTES)
        if not data:
            raise ValueError("Empty Map Local download")
        result.update(status="ok", sha256=hashlib.sha256(data).hexdigest(), bytes=len(data),
                      final_url=final_url, content_type=content_type)
    except (OSError, ValueError, HTTPException) as exc:
        result.update(status="download-failed", error=f"{type(exc).__name__}: {exc}")
    return result


def audit_summary(results: list[dict[str, Any]]) -> dict[str, int]:
    return {"total": len(results), **{
        status: sum(item["status"] == status for item in results)
        for status in ("ok", "needs-review", "download-failed")
    }}


def check_remote_scripts(surge_dir: Path, *, workers: int = 6, timeout: float = 20,
                         user_agent: str = LOON_USER_AGENT) -> dict[str, Any]:
    urls, files = collect_resource_urls(surge_dir)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda url: audit_script(url, urls[url], timeout, user_agent), urls))
        maps = list(pool.map(lambda url: audit_map_file(url, files[url], timeout, user_agent), files))
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user_agent": user_agent,
        "scope": "Script API matches are lexical hints. Map Local checks cover downloads and size only.",
        "summary": audit_summary(results),
        "scripts": results,
        "map_local_summary": audit_summary(maps),
        "map_local": maps,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--surge-dir", type=Path, default=Path("Surge"))
    parser.add_argument("--report-path", type=Path, default=Path(".tmp/remote-script-audit.json"))
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--user-agent", default=LOON_USER_AGENT)
    parser.add_argument("--strict", action="store_true", help="Exit nonzero on download failures or API review findings")
    args = parser.parse_args()
    if not args.surge_dir.is_dir() or not any(args.surge_dir.glob("*.sgmodule")):
        parser.error("surge-dir must contain generated .sgmodule files")
    if not 1 <= args.workers <= 16 or args.timeout <= 0:
        parser.error("workers must be 1..16 and timeout must be positive")
    report = check_remote_scripts(args.surge_dir, workers=args.workers, timeout=args.timeout, user_agent=args.user_agent)
    args.report_path.parent.mkdir(parents=True, exist_ok=True)
    args.report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False))
    print("Map Local", json.dumps(report["map_local_summary"]))
    print(f"Remote script audit: {args.report_path}")
    resources = report["scripts"] + report["map_local"]
    for item in resources:
        if item["status"] != "ok":
            detail = item.get("error") or ", ".join(sorted({hit["api"] for hit in item["api_hits"]}))
            print(f"{item['status']}: {item['url']}: {detail}")
    if args.strict and any(item["status"] != "ok" for item in resources):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
