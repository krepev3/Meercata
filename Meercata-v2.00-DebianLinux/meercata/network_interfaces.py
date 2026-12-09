"""Read-only Linux interface inventory and conservative configuration edits."""
from __future__ import annotations

import copy
import json
import os
import re
import tomllib
from pathlib import Path

from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError, MeercataError
from meercata.health_config import load_health_config

INTERFACE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z")
PLAN_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def read_os_route(family: str, uid: int, *, runner_factory=CommandRunner) -> dict:
    """Resolve fixed Internet destinations through netlink; send no probe packets.

    Inspect the winning FIB entry too, so ECMP is not mistaken for one
    universally selected interface. UID selects the caller's routing policy.
    """
    if family not in {"ipv4", "ipv6"} or type(uid) is not int or not 0 <= uid <= 0xFFFFFFFF:
        raise IdsOperationError("invalid OS route lookup")
    flag, destination = ("-4", "1.1.1.1") if family == "ipv4" else ("-6", "2606:4700:4700::1111")
    base = ("/usr/sbin/ip", "-j", flag, "route", "get", destination, "uid", str(uid))
    responses = []
    for suffix in ((), ("fibmatch",)):
        command = "interface.route." + family + (".fib" if suffix else ".selected")
        try:
            result = runner_factory({command: CommandDefinition.fixed(base + suffix, timeout_seconds=3)},
                                    max_output_bytes=64 * 1024).run(command)
            if result.stdout_truncated or result.stderr_truncated:
                return {"status": "unavailable"}
            if not result.succeeded:
                missing = ("network is unreachable", "address family not supported")
                if not result.timed_out and any(text in result.stderr.lower() for text in missing):
                    return {"status": "no-route"}
                return {"status": "unavailable"}
            values = json.loads(result.stdout)
            if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
                return {"status": "unavailable"}
            responses.append(values[0])
        except (OSError, ValueError):
            return {"status": "unavailable"}
    selected, fib = responses
    if selected.get("type", "unicast") != "unicast" or fib.get("type", "unicast") != "unicast":
        return {"status": "unavailable"}
    nexthops = fib.get("nexthops")
    if nexthops is not None:
        if not isinstance(nexthops, list) or not nexthops:
            return {"status": "unavailable"}
        hop_names = [item.get("dev") for item in nexthops if isinstance(item, dict)]
        if len(hop_names) != len(nexthops) or any(not isinstance(name, str) for name in hop_names):
            return {"status": "unavailable"}
        names = set(hop_names)
        if len(names) != 1:
            return {"status": "ambiguous"}
    elif "nhid" in fib:
        return {"status": "ambiguous"}
    else:
        if not isinstance(fib.get("dev"), str):
            return {"status": "unavailable"}
        names = {fib["dev"]}
    name = selected.get("dev")
    if not isinstance(name, str) or name not in names:
        return {"status": "unavailable"}
    return {"status": "route", "interface": name}


def detect_os_connection(*, uid: int | None = None, route_reader=read_os_route,
                         interface_reader=None) -> dict:
    """Find one active capture-compatible OS egress, or explain ambiguity."""
    uid = os.getuid() if uid is None else uid
    routes = []
    for family in ("ipv4", "ipv6"):
        route = route_reader(family, uid)
        routes.append({"family": family, **route})
    result = {"schema_version": 1, "uid": uid, "interface": None, "routes": routes}
    if any(route["status"] == "ambiguous" for route in routes):
        return {**result, "status": "ambiguous", "reason": "OS routing has multiple possible interfaces; select a capture interface explicitly."}
    if any(route["status"] not in {"route", "no-route"} for route in routes):
        return {**result, "status": "unavailable", "reason": "OS routing could not be resolved reliably; select an interface explicitly or retry detection."}
    names = {route["interface"] for route in routes if route["status"] == "route"}
    if not names:
        return {**result, "status": "no-connection", "reason": "No active OS Internet route was found. Connect Wi-Fi/Ethernet or select a local capture interface explicitly."}
    if len(names) != 1:
        return {**result, "status": "ambiguous", "reason": "IPv4 and IPv6 use different interfaces; select which connection IDS should monitor."}
    name = names.pop()
    try:
        target = (interface_reader or interface_details)(name)
    except IdsOperationError:
        return {**result, "status": "unsupported", "reason": "The OS route uses an unavailable or unsupported capture interface, such as a tunnel. Select an interface explicitly."}
    if target["state"] != "up":
        return {**result, "status": "no-connection", "reason": "The interface selected by OS routing is not up. Connect it or select another interface."}
    return {**result, "status": "detected", "interface": name, "target": target,
            "reason": f"OS route lookups select {name}."}


def validate_interface(name: str) -> str:
    if not isinstance(name, str) or not INTERFACE_NAME.fullmatch(name) or name == "lo":
        raise IdsOperationError("choose an existing Ethernet or Wi-Fi capture interface")
    return name


def interface_details(name: str, root: Path = Path("/sys/class/net")) -> dict:
    validate_interface(name)
    directory = root / name
    try:
        index = int((directory / "ifindex").read_text())
        link_type = int((directory / "type").read_text())
        state = (directory / "operstate").read_text().strip()
    except (OSError, ValueError) as exc:
        raise IdsOperationError(f"interface {name} is missing or unreadable") from exc
    if index < 1 or link_type != 1:
        raise IdsOperationError("capture selection requires an Ethernet-compatible interface")
    return {"name": name, "ifindex": index, "state": state,
            "kind": "wifi" if (directory / "wireless").is_dir() else
                    ("ethernet" if (directory / "device").exists() else "virtual")}


def list_interfaces(paths, *, root: Path = Path("/sys/class/net"), detector=None) -> dict:
    try:
        current = load_health_config(paths).interface
    except (MeercataError, OSError):
        current = None
    try:
        names = sorted(path.name for path in root.iterdir())
    except OSError as exc:
        raise IdsOperationError("cannot read Linux network interfaces") from exc
    if len(names) > 1024:
        raise IdsOperationError("interface inventory exceeds its bound")
    interfaces = []
    detection = (detector or detect_os_connection)(uid=os.getuid())
    for name in names:
        try:
            value = interface_details(name, root)
        except IdsOperationError:
            continue
        interfaces.append({**value, "current": name == current, "os_selected": name == detection["interface"]})
    interfaces.sort(key=lambda item: (not item["os_selected"], not item["current"], item["kind"] == "virtual", item["name"]))
    return {"schema_version": 1, "configured_interface": current, "interfaces": interfaces,
            "detected_connection": detection}


def edit_controller(raw: bytes, interface: str) -> bytes:
    """Preserve comments/tables and prove that only health.interface changed."""
    validate_interface(interface)
    try:
        text = raw.decode("utf-8")
        before = tomllib.loads(text)
        if before.get("health", {}).get("mode") != "ids":
            raise IdsOperationError("interface configuration is available only in IDS mode")
        if before["health"].get("interface") == interface:
            return raw
        lines = text.splitlines(keepends=True)
        in_health = False
        matches = []
        for index, line in enumerate(lines):
            if re.match(r"^\s*\[", line):
                in_health = bool(re.fullmatch(r"\s*\[health\]\s*(?:#.*)?\r?\n?", line))
            if in_health:
                match = re.fullmatch(r'''(\s*interface\s*=\s*)("[^"\r\n]*"|'[^'\r\n]*')(\s*(?:#.*)?)(\r?\n)?''', line)
                if match:
                    matches.append((index, match))
        if len(matches) != 1:
            raise IdsOperationError("use a single plain interface assignment in the [health] table")
        index, match = matches[0]
        lines[index] = match[1] + json.dumps(interface) + match[3] + (match[4] or "")
        updated = "".join(lines)
        expected = copy.deepcopy(before)
        expected["health"]["interface"] = interface
        if tomllib.loads(updated) != expected:
            raise IdsOperationError("controller edit would change unrelated configuration")
        return updated.encode()
    except (UnicodeError, ValueError, TypeError, AttributeError) as exc:
        raise IdsOperationError("cannot safely edit the controller TOML") from exc


def edit_suricata(raw: bytes, interface: str) -> tuple[bytes, str]:
    """Edit one YAML scalar by source span; never serialize the whole document."""
    import yaml
    from yaml.nodes import MappingNode, ScalarNode, SequenceNode
    from yaml.tokens import AliasToken, AnchorToken, TagToken

    validate_interface(interface)

    class UniqueLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if key == "<<" or key in result:
                    raise IdsOperationError("duplicate or merged YAML keys require manual configuration")
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    try:
        text = raw.decode("utf-8")
        if any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in yaml.scan(text)):
            raise IdsOperationError("YAML aliases, anchors and explicit tags require manual configuration")
        before = yaml.load(text, Loader=UniqueLoader)
        root = yaml.compose(text, Loader=UniqueLoader)
        if not isinstance(root, MappingNode) or not isinstance(before, dict) or "include" in before:
            raise IdsOperationError("an included or non-mapping YAML configuration requires manual configuration")
        matches = [value for key, value in root.value if key.value == "af-packet"]
        if len(matches) != 1 or not isinstance(matches[0], SequenceNode):
            raise IdsOperationError("a plain af-packet interface list is required")
        selected = []
        for index, entry in enumerate(matches[0].value):
            if not isinstance(entry, MappingNode):
                raise IdsOperationError("af-packet entries must be mappings")
            values = {key.value: value for key, value in entry.value}
            name = values.get("interface")
            if not isinstance(name, ScalarNode) or name.tag != "tag:yaml.org,2002:str":
                raise IdsOperationError("each af-packet entry requires a plain interface name")
            settings = before["af-packet"][index]
            if settings.get("copy-mode") not in (None, "none") or settings.get("copy-iface") not in (None, ""):
                raise IdsOperationError("inline/copy capture cannot be changed by the passive IDS selector")
            if name.value != "default":
                selected.append((index, name))
        if len(selected) != 1:
            raise IdsOperationError("exactly one explicit af-packet capture interface is required")
        index, node = selected[0]
        validate_interface(node.value)
        if node.value == interface:
            return raw, node.value
        updated = text[:node.start_mark.index] + json.dumps(interface) + text[node.end_mark.index:]
        expected = copy.deepcopy(before)
        expected["af-packet"][index]["interface"] = interface
        if yaml.load(updated, Loader=UniqueLoader) != expected:
            raise IdsOperationError("YAML edit would change unrelated configuration")
        return updated.encode(), node.value
    except (yaml.YAMLError, UnicodeError, ValueError, TypeError, AttributeError, KeyError) as exc:
        raise IdsOperationError("cannot safely edit this Suricata YAML configuration") from exc
