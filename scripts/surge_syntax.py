"""Tokenization shared by conversion preflight and output validation."""

import base64
import re
from urllib.parse import urlsplit

try:
    from kelee_resources import has_local_link
except ModuleNotFoundError:
    from scripts.kelee_resources import has_local_link


SCRIPT_REQUIREMENT = re.compile(r" #!REQUIREMENT \('\{\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}\}'=='true'\)$")


def tokenize_surge_line(line: str) -> list[str]:
    tokens: list[str] = []
    token: list[str] = []
    quote = ""
    escaped = False
    token_started = False

    for char in line:
        if escaped:
            token.append(char)
            escaped = False
            token_started = True
            continue
        if quote and char == "\\":
            token.append(char)
            escaped = True
            token_started = True
            continue
        if char in ("'", '"'):
            if quote == char:
                quote = ""
            elif not quote:
                quote = char
                token_started = True
            else:
                token.append(char)
            continue
        if char.isspace() and not quote:
            if token_started:
                tokens.append("".join(token))
                token = []
                token_started = False
            continue
        token.append(char)
        token_started = True

    if quote:
        raise ValueError("unclosed quote")
    if escaped:
        raise ValueError("trailing escape")
    if token_started:
        tokens.append("".join(token))
    return tokens


def map_local_options(line: str) -> dict[str, str]:
    options = {}
    for token in tokenize_surge_line(line)[1:]:
        key, sep, value = token.partition("=")
        if sep:
            options[key] = value
    return options


def map_local_has_local_link(options: dict[str, str]) -> bool:
    """Inspect the data field, including serialized mocks, never the URL matcher."""
    data = options.get("data", "")
    if options.get("data-type") == "base64":
        data = base64.b64decode(data, validate=True).decode("utf-8", errors="replace")
    return has_local_link(data)


def map_local_url(line: str) -> str | None:
    """Return a remote data file, never a URL mentioned in the matcher or inline body."""
    options = map_local_options(line)
    data = options.get("data", "")
    if options.get("data-type", "file") != "file" or not data.lower().startswith(("http://", "https://")):
        return None
    url = urlsplit(data)
    if (not url.hostname or url.port == 0 or url.netloc.endswith(":") or url.username is not None
            or any(char.isspace() or char in '"\\' for char in data)):
        raise ValueError("Invalid remote Map Local URL")
    return data
