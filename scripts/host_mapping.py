"""Parse the common subset of Loon and Surge [Host] entries."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit


class UnverifiedHost(ValueError):
    """The entry has no verified equivalent in a standalone Surge module."""


@dataclass(frozen=True)
class HostMapping:
    name: str
    alias: str
    addresses: tuple[str, ...]
    servers: tuple[str, ...]

    def surge_line(self) -> str:
        value = self.alias or ", ".join(self.addresses)
        if self.servers:
            value += (", " if self.alias else "") + "server:" + ", ".join(self.servers)
        return f"{self.name} = {value}"


def _domain(name: str) -> str:
    labels = name.split(".")
    if len(name) > 253 or all(part.isdigit() for part in labels) or not all(
        re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label)
        for label in labels
    ):
        raise ValueError(f"Invalid Host name: {name!r}")
    return name.lower()


def _address(value: str) -> str:
    if "%" in value:
        raise ValueError("Scoped IPv6 literals are not supported in Host mappings")
    return str(ipaddress.ip_address(value))


def _server(value: str) -> str:
    if value == "system":
        return value
    if "://" not in value:
        return _address(value)
    url = urlsplit(value)
    if url.scheme not in {"https", "h3", "quic"}:
        raise UnverifiedHost(f"Unverified Host DNS protocol: {url.scheme}")
    if (not url.hostname or url.username is not None or url.port == 0 or url.netloc.endswith(":")
            or url.fragment or any(c.isspace() or c in '"\\{}' for c in value)):
        raise ValueError("Invalid Host DNS URL")
    try:
        _address(url.hostname)
    except ValueError:
        _domain(url.hostname)
    return value


def _values(value: str, *, surge: bool) -> list[str]:
    quoted = len(value) >= 2 and value[0] == value[-1] == '"'
    if quoted and not surge:
        value = value[1:-1]
    if '"' in value or not value or (not surge and not quoted and "," in value):
        raise ValueError("Loon requires a quoted list and Surge requires an unquoted list")
    parts = [part.strip() for part in value.split(",")]
    if not all(parts):
        raise ValueError("Empty item in Host mapping")
    return parts


def _servers(value: str, *, surge: bool) -> tuple[str, ...]:
    servers = tuple(_server(s) for s in _values(value, surge=surge))
    if "system" in servers and len(servers) > 1:
        raise UnverifiedHost("Surge accepts system only as the sole DNS server")
    return servers


def parse_host(line: str, *, surge: bool = False) -> HostMapping:
    key, sep, value = line.partition("=")
    key, value = key.strip(), value.strip()
    if not sep or not key or not value:
        raise ValueError("Host mapping requires a name and a value")
    if key.lower().startswith("ssid:") or value.startswith("ip-mode:") or re.search(
        r",\s*use-in-proxy\s*=", value, re.I
    ):
        raise UnverifiedHost("SSID, ip-mode and use-in-proxy have no verified Surge Host equivalent")
    if any(token in line for token in ("${", "{{{")):
        raise UnverifiedHost("Variable Host mappings are not supported")
    try:
        _address(key)
    except ValueError:
        pass
    else:
        raise UnverifiedHost("IP-to-IP mappings are not Surge DNS records")
    if key.startswith("*."):
        name = "*." + _domain(key[2:])
    elif "*" in key or "?" in key:
        raise UnverifiedHost("Only a leading *. wildcard is verified for Host mappings")
    else:
        name = _domain(key)
    if value.startswith("server:"):
        return HostMapping(name, "", (), _servers(value[7:].strip(), surge=surge))
    first, comma, rest = value.partition(",")
    if not value.startswith('"'):
        try:
            _address(first.strip())
        except ValueError:
            alias = _domain(first.strip())
            if not comma:
                return HostMapping(name, alias, (), ())
            prefix = "server:" if surge else "server="
            if not rest.strip().startswith(prefix):
                raise ValueError(f"Expected {prefix} after Host alias")
            servers = _servers(rest.strip()[len(prefix):].strip(), surge=surge)
            return HostMapping(name, alias, (), servers)
    addresses = _values(value, surge=surge)
    return HostMapping(name, "", tuple(_address(ip) for ip in addresses), ())


def check_host_set(mappings: list[HostMapping]) -> None:
    names = {item.name for item in mappings}
    if len(names) != len(mappings):
        raise UnverifiedHost("Duplicate Host entries have ambiguous priority")
    # Loon may reapply a fixed mapping to an alias target. Surge never does.
    suffixes = [key[1:] for key in names if key.startswith("*.")]
    for item in mappings:
        if item.alias and (item.alias in names or any(item.alias.endswith(s) for s in suffixes)):
            raise UnverifiedHost("Host alias target also has a local mapping")
        if any(item.name != "*" + suffix and item.name.endswith(suffix) for suffix in suffixes):
            raise UnverifiedHost("Overlapping Host wildcards have unverified priority")
