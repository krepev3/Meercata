"""Interactive SEC//OPS pairing. The pending key cannot deliver events during a test."""
from __future__ import annotations

from dataclasses import replace
import fcntl
import grp
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import tempfile
import time
import tomllib
from urllib.parse import urlsplit

from meercata.errors import MonitorDeliveryError
from meercata.health_config import _read_config, load_health_config
from meercata.locking import ControllerLock
from meercata.monitor_delivery import (DeliveryConfig, _endpoint, _read_token,
                                       _validate_ca_file, load_delivery_config)
from meercata.paths import MeercataPaths

INGEST = "/api/honeypot/meercata/events"
PROBE = "/api/honeypot/meercata/pair"
SENSOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
KEY = re.compile(r"[A-Za-z0-9_-]{43}")
PENDING = ".secops-pairing.json"


def _target(endpoint):
    try:
        target = urlsplit(_endpoint(endpoint))
    except (ValueError, MonitorDeliveryError):
        raise MonitorDeliveryError("Enter the complete HTTPS ingest URL from SEC//OPS.") from None
    if target.path != INGEST or any(ord(c) < 33 or ord(c) > 126 or c in "?#" for c in endpoint):
        raise MonitorDeliveryError("Use the SEC//OPS HTTPS endpoint ending in " + INGEST)
    return target


def probe(config, key, interface, sensor=None):
    target = _target(config.endpoint)
    if not KEY.fullmatch(key):
        raise MonitorDeliveryError("Expected a SEC//OPS API key.")
    request = {"action": "check", "interface": interface}
    if sensor is not None:
        request.update(action="pair", sensor=sensor)
    try:
        context = ssl.create_default_context(cafile=str(config.ca_file) if config.ca_file else None)
        conn = http.client.HTTPSConnection(target.hostname, target.port or 443,
                                           context=context, timeout=min(6, config.timeout_seconds))
        try:
            conn.request("POST", PROBE, body=json.dumps(request).encode("ascii"),
                         headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                reason = {401: "Credential rejected", 409: "Sensor ID or capture interface mismatch",
                          404: "Update the SEC//OPS receiver to support pairing"}.get(
                              response.status, "Receiver did not accept the connection test")
                raise MonitorDeliveryError(f"{reason} (HTTP {response.status}).")
            raw = response.read(1025)
            if len(raw) > 1024 or response.headers.get_content_type() != "application/json":
                raise MonitorDeliveryError("Unexpected connection test response.")
            result = json.loads(raw)
        finally:
            conn.close()
    except ssl.SSLError:
        raise MonitorDeliveryError("HTTPS certificate verification or TLS negotiation failed.") from None
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise MonitorDeliveryError("Cannot verify SEC//OPS. Check the endpoint, TLS trust and network.") from None
    if (not isinstance(result, dict) or set(result) != {"sensor", "interface", "status"}
            or result["interface"] != interface or not isinstance(result["sensor"], str)
            or not SENSOR.fullmatch(result["sensor"]) or (sensor and result["sensor"] != sensor)
            or result["status"] not in (("waiting", "verified", "active") if sensor else ("active",))):
        raise MonitorDeliveryError("Receiver confirmation did not match this sensor and interface.")
    return result


def _save(path, data, mode, gid):
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".meercata-pair-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(fd, -1, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        os.replace(temp, path)
        parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def _safe(path, directory=False):
    info = path.lstat()
    expect = stat.S_ISDIR if directory else stat.S_ISREG
    if not expect(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise MonitorDeliveryError("Unsafe pairing configuration path or permissions.")
    return info


def _configuration(paths):
    _safe(paths.config_dir, True)
    _safe(paths.controller_config_file)
    _safe(paths.monitor_delivery_token_dir, True)
    health = load_health_config(paths)
    if health.mode != "ids":
        raise MonitorDeliveryError("Pairing requires the passive IDS profile.")
    raw = _read_config(paths.controller_config_file)
    config = load_delivery_config(paths) if "monitor_delivery" in raw else DeliveryConfig(
        "", paths.monitor_delivery_token_file)
    if (config.token_file.parent != paths.monitor_delivery_token_dir or
            config.token_file.name == PENDING or config.token_file == config.ca_file):
        raise MonitorDeliveryError("Use a dedicated key file directly under the credentials directory.")
    binding = hashlib.sha256(paths.controller_config_file.read_bytes())
    if config.token_file.exists() or config.token_file.is_symlink():
        _safe(config.token_file)
        binding.update(_read_token(config.token_file, production=paths == MeercataPaths.production()).encode())
    if config.ca_file:
        if config.ca_file == paths.monitor_delivery_token_dir / PENDING:
            raise MonitorDeliveryError("The pending file cannot be used as a CA file.")
        _validate_ca_file(config.ca_file, production=paths == MeercataPaths.production())
        binding.update(config.ca_file.read_bytes())
    return health.interface, config, binding.hexdigest()


def _new_config(original, endpoint, token_file):
    """Prepare the exact settings change before presenting a key to the operator."""
    expected = tomllib.loads(original)
    values = {"endpoint": endpoint, "token_file": str(token_file)}
    block = expected.setdefault("monitor_delivery", {})
    if block.get("endpoint") == endpoint:
        return None
    block.update(values)
    lines = original.splitlines(keepends=True)
    headers = [i for i, line in enumerate(lines)
               if re.fullmatch(r'\s*\[monitor_delivery\]\s*(?:#.*)?', line.strip())]
    if not headers:
        lines.append("\n[monitor_delivery]\n")
        headers = [len(lines)-1]
    start = headers[0]+1
    end = next((i for i in range(start, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    kept = [line for line in lines[start:end] if not re.match(r"\s*(endpoint|token_file)\s*=", line)]
    lines[start:end] = [k+" = "+json.dumps(v)+"\n" for k,v in values.items()] + kept
    candidate = "".join(lines)
    if tomllib.loads(candidate) != expected:
        raise MonitorDeliveryError("Cannot safely preserve this TOML layout. Review monitor_delivery.")
    return candidate.encode()


def _activate(paths, pending, record, config, token_path, candidate):
    lock = ControllerLock(paths.controller_lock_file)
    lock.acquire("ids.pair")
    with lock:
        if _configuration(paths)[2] != record["binding"]:
            raise MonitorDeliveryError("Configuration or credentials changed. Pending key retained for review.")
        verified = probe(config, record["key"], record["interface"])
        if verified["status"] != "active" or verified["sensor"] != record["sensor"]:
            raise MonitorDeliveryError("SEC//OPS did not confirm activation. Local settings preserved.")
        if candidate is not None and (token_path.exists() or token_path.is_symlink()):
            raise MonitorDeliveryError("New credential path is occupied. Review before activating.")
        gid = grp.getgrnam("meercata").gr_gid if paths == MeercataPaths.production() else os.getegid()
        _save(token_path, (record["key"]+"\n").encode("ascii"), 0o640, gid)
        if candidate is not None:
            info = _safe(paths.controller_config_file)
            _save(paths.controller_config_file, candidate, stat.S_IMODE(info.st_mode), info.st_gid)
        pending.unlink()


def _prompt(stdin, stdout, text):
    print(text, end="", file=stdout, flush=True)
    answer = stdin.readline()
    if not answer:
        raise EOFError
    return answer.strip()


def _pair(paths, action, stdin, stdout):
    def say(text):
        print(text, file=stdout, flush=True)

    def ask(text):
        return _prompt(stdin, stdout, text)

    interface, config, binding = _configuration(paths)
    pending = paths.monitor_delivery_token_dir / PENDING
    if action == "test":
        key = _read_token(config.token_file, production=paths == MeercataPaths.production())
        result = probe(config, key, interface)
        say(f"Connected over HTTPS · {result['sensor']} · {interface}. No alert sent.")
        return 0
    if action == "resume":
        if not pending.exists():
            raise MonitorDeliveryError("No pending key. Generate one first.")
        meta = _safe(pending)
        if meta.st_mode & 0o077 or meta.st_size > 4096:
            raise MonitorDeliveryError("Unsafe pending key file.")
        record = json.loads(pending.read_bytes())
        if (not isinstance(record, dict) or record.get("binding") != binding or
                record.get("interface") != interface or not SENSOR.fullmatch(record.get("sensor", "")) or
                not KEY.fullmatch(record.get("key", ""))):
            raise MonitorDeliveryError("Pending pairing does not match the current configuration.")
    else:
        if pending.exists() or pending.is_symlink():
            say("A pending key exists. If SEC//OPS has activated it, resume pairing instead.")
            if ask("Discard this pending key and generate a new one? [y/N] ").lower() not in ("y","yes"):
                return 0
        sensor = ask("SEC//OPS sensor ID (exact spelling)  ")
        if not SENSOR.fullmatch(sensor):
            raise MonitorDeliveryError("Invalid sensor ID. Use 1–64 letters, digits, dots, hyphens or underscores.")
        endpoint = config.endpoint
        if action == "configure" or not endpoint:
            endpoint = ask("Paste the HTTPS events endpoint from SEC//OPS  ")
        record = dict(sensor=sensor, interface=interface, endpoint=endpoint,
                      key=secrets.token_urlsafe(32), binding=binding)
    _target(record["endpoint"])
    changed = config.endpoint != record["endpoint"]
    token_path = config.token_file
    if changed:
        token_path = pending.parent / ("secops-" + secrets.token_hex(10) + ".token")
    candidate = _new_config(paths.controller_config_file.read_text(), record["endpoint"], token_path)
    config = replace(config, endpoint=record["endpoint"])
    say(f"Sensor  {record['sensor']}   Interface  {interface}\nReceiver  {config.endpoint}")
    say("Activation in SEC//OPS will switch local delivery, including pending events, to this sensor.")
    say("Testing sends no alerts. Previously failed alerts are not replayed.")
    say("Keep this terminal private. Anyone with the active key can submit alerts.")
    if ask("Show the pending key here and wait for activation? [y/N] ").lower() not in ("y", "yes"):
        return 0
    if action != "resume":
        _save(pending, json.dumps(record).encode(), 0o600, -1)
    say("In SEC//OPS → Administrator maintenance → Meercata API management, choose")
    say("Pair new sensor or Pair sensor key. Paste this key only there, then select Test connection.")
    say("\n" + record["key"] + "\n")
    say("Waiting up to 5 minutes. Ctrl+C pauses pairing. Use Resume to continue.")
    deadline = time.monotonic() + 300
    last = None
    while time.monotonic() < deadline:
        status = probe(config, record["key"], interface, record["sensor"])["status"]
        if status == "active":
            _activate(paths, pending, record, config, token_path, candidate)
            say(f"Connected · {record['sensor']} · {interface}. API key activated.")
            say("Check delivery health separately for queued events and dead letters.")
            say("Clear the key from your clipboard and terminal scrollback.")
            return 0
        if status != last:
            say("Connection verified. Select Activate connection in SEC//OPS." if status == "verified"
                else "SEC//OPS reached. Waiting for a matching test.")
            last = status
        time.sleep(2)
    raise MonitorDeliveryError("Pairing timed out. Resume to retry with the same pending key.")


def run_pairing(paths, action, stdin, stdout):
    if os.geteuid() != 0:
        raise MonitorDeliveryError("API pairing and testing require a root terminal.")
    if action != "test" and not (stdin.isatty() and stdout.isatty()):
        raise MonitorDeliveryError("Pairing requires an interactive terminal.")
    try:
        if action not in {"test","generate","resume","configure"}:
            raise MonitorDeliveryError("Unknown API management action.")
        directory = os.open(paths.monitor_delivery_token_dir, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return _pair(paths, action, stdin, stdout)
        finally:
            os.close(directory)
    except BlockingIOError:
        raise MonitorDeliveryError("Another pairing session is open.") from None
    except (KeyboardInterrupt, EOFError):
        print("\nPairing interrupted. Resume to check any pending key.", file=stdout)
        return 130
    except (ValueError, TypeError, KeyError, OSError):
        raise MonitorDeliveryError("Check the protected delivery configuration and credentials. "
                                   "Use Resume if activation was interrupted.") from None
