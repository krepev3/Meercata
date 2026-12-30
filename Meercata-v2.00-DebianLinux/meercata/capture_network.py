"""Optional interface-scoped network settings for the SEC//OPS capture sample."""
from __future__ import annotations

import ipaddress
import json
import re

from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError
from meercata.network_interfaces import interface_details


def _read(*argv: str) -> str | None:
    # Only local device queries. Bound work inside the nine-second capture worker.
    command = CommandDefinition.fixed(argv, timeout_seconds=0.6)
    try:
        result = CommandRunner({"read": command}, max_output_bytes=32768,
                               termination_grace_seconds=0.05).run("read")
    except OSError:
        return None
    if result.succeeded and not result.stdout_truncated and not result.stderr_truncated:
        return result.stdout
    return None


def _ip(*args: str) -> list[dict] | None:
    try:
        rows = json.loads(_read("/usr/sbin/ip", "-j", *args) or "null")
    except (ValueError, RecursionError):
        return None
    if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
        return rows
    return None


def _addresses(name: str, index: int) -> list[str] | None:
    rows = _ip("address", "show", "dev", name)
    if (not rows or len(rows) != 1 or rows[0].get("ifname") != name
            or rows[0].get("ifindex") != index):
        return None
    entries = rows[0].get("addr_info")
    if not isinstance(entries, list):
        return None
    result = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("tentative") or entry.get("dadfailed"):
            continue
        addr, prefix = entry.get("local"), entry.get("prefixlen")
        if not isinstance(addr, str) or "%" in addr or type(prefix) is not int:
            continue
        try:
            value = ipaddress.ip_interface(f"{addr}/{prefix}")
        except ValueError:
            continue
        if value.ip.is_multicast or value.ip.is_unspecified or value.ip.is_loopback:
            continue
        if value not in result:
            result.append(value)
    # Prefer routable addresses over link-local addresses, keeping both families.
    result.sort(key=lambda value: value.ip.is_link_local)
    return [s for v in (4, 6) for s in [str(x) for x in result if x.version == v][:2]]


def _gateway(name: str, version: int) -> str | None:
    rows = _ip(f"-{version}", "route", "show", "default", "dev", name)
    if not rows:
        return None
    candidates = []
    for row in rows:
        gateway = row.get("gateway")
        metric = row.get("metric", 0)
        if (row.get("dst") != "default" or row.get("dev", name) != name
                or not isinstance(gateway, str) or "%" in gateway or type(metric) is not int):
            continue
        try:
            value = ipaddress.ip_address(gateway)
        except ValueError:
            continue
        if value.version == version and not (value.is_unspecified or value.is_multicast):
            candidates.append((metric, str(value)))
    return min(candidates)[1] if candidates else None


def _dns(name: str) -> list[str] | None:
    # Do not copy resolv.conf. Host-wide settings may belong to another interface.
    text = _read("/usr/bin/nmcli", "-t", "-e", "no", "-f", "IP4.DNS,IP6.DNS",
                 "device", "show", name)
    if text is None:
        return None
    servers = []
    for line in text.splitlines():
        key, _, address = line.partition(":")
        field = re.fullmatch(r"IP([46])\.DNS\[[0-9]+\]", key)
        address, sep, scope = address.partition("%")
        if not field or (sep and scope != name):
            continue
        try:
            value = ipaddress.ip_address(address)
        except ValueError:
            continue
        if (str(value.version) == field[1] and not value.is_unspecified
                and not value.is_multicast and str(value) not in servers):
            servers.append(str(value))
    return servers[:4]


def network_snapshot(name: str) -> dict | None:
    """Read the registered interface only. Ignore a link replaced mid-sample."""
    try:
        link = interface_details(name)
        state = link["state"]
        if state not in {"up", "down", "dormant", "lowerlayerdown", "notpresent", "testing"}:
            state = "unknown"
        data = dict(link=state, kind=link["kind"], addresses=_addresses(name, link["ifindex"]),
                    gateway4=_gateway(name, 4), gateway6=_gateway(name, 6), dns=_dns(name))
        if interface_details(name) == link:
            return data
    except (IdsOperationError, OSError, ValueError):
        pass
    return None
