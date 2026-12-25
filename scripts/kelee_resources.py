"""Kelee resource identity and checks for literal local URLs. Never resolve links found in content."""
from __future__ import annotations

from http.client import HTTPException
import ipaddress
import re
import socket
import time
import urllib.error
from urllib.parse import unquote, urlsplit
import urllib.request


LEGACY_JS = "https://kelee.one/Resource/JavaScript/"
HUB_JS = "https://hub.kelee.one/js/"
MAX_SCRIPT_BYTES = 8 * 1024 * 1024


def reviewed_script_key(url: str) -> str:
    """For exact policy lookups only. Do not normalize paths or change the URL we load."""
    return LEGACY_JS + url[len(HUB_JS):] if url.startswith(HUB_JS) else url


def script_locations(relative_path: str) -> frozenset[str]:
    return frozenset(base + relative_path for base in (LEGACY_JS, HUB_JS))


def non_public_host(host: str, *, allow_loopback: bool = False) -> bool:
    host = unquote(host).lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return not allow_loopback
    if not host or host.endswith((".local", ".lan", ".internal")):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Some HTTP clients interpret abbreviated, octal or integer IPv4 literals.
        try:
            address = ipaddress.ip_address(socket.inet_aton(host))
        except (OSError, ValueError, UnicodeError):
            return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if allow_loopback and address.is_loopback:
        return False
    return not address.is_global or address.is_multicast


def check_download_url(url: str) -> None:
    parsed = urlsplit(url)
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username is not None
            or "\\" in parsed.netloc or parsed.port == 0 or non_public_host(parsed.hostname)):
        raise ValueError("Expected a public HTTP(S) resource URL")


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_download_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_CheckedRedirect())


def open_resource(request: urllib.request.Request, *, timeout: float):
    check_download_url(request.full_url)
    return _OPENER.open(request, timeout=timeout)


def download_script(url: str, timeout: float, user_agent: str, *, limit: int = MAX_SCRIPT_BYTES) -> tuple[bytes, str, str]:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "*/*"})
    for attempt in range(2):
        try:
            with open_resource(request, timeout=timeout) as response:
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


# Require a complete authority. A JS regex like /http:\/\/119\.29\./ must
# not be read as the abbreviated IPv4 literal "119".
_AUTHORITY = re.compile(
    r"""https?://(?:[^\s/@"'<>?#]+@)?(\[[\da-f:.%]+\]|[a-z0-9._%-]+)(?=$|[\s:/?#"'<>),\x60\]}])""",
    re.I,
)


def has_local_link(text: str, *, allow_loopback: bool = False) -> bool:
    return any(non_public_host(match[1].strip("[]"), allow_loopback=allow_loopback)
               for match in _AUTHORITY.finditer(text.replace(r"\/", "/")))


def safe_metadata_value(key: str, value: str) -> str:
    if key == "author":
        # Keep attribution and public co-author links intact.
        value = re.sub(r"\[https?://[^\s]+?\](?=,|\s|$)",
                       lambda m: "" if has_local_link(m[0]) else m[0], value, flags=re.I)
    return "" if has_local_link(value) else value


def checked_script_text(data: bytes, content_type: str = "") -> str:
    if len(data) > MAX_SCRIPT_BYTES:
        raise ValueError(f"Remote resource exceeds {MAX_SCRIPT_BYTES} bytes")
    text = data.decode("utf-8-sig")
    if not text.strip() or content_type == "text/html" or re.match(r"\s*(?:<!doctype html|<html)\b", text, re.I):
        raise ValueError("Expected JavaScript; received empty content or HTML")
    return text
