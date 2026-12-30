"""Send one short-lived passive capture sample to a paired SEC//OPS receiver."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import time

from meercata.capture_network import network_snapshot
from meercata.errors import MonitorDeliveryError
from meercata.health import HealthService
from meercata.health_config import load_health_config
from meercata.monitor_delivery import _read_token, _validate_ca_file, load_delivery_config
from meercata.pairing import KEY, _target
from meercata.paths import MeercataPaths


CAPTURE_PATH = "/api/honeypot/meercata/capture"


def _invocation(unit: str) -> str:
    try:
        value = subprocess.check_output(
            ["/usr/bin/systemctl", "show", unit, "--property=InvocationID", "--value"],
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}, timeout=2, text=True,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return value if re.fullmatch("[0-9a-f]{32}", value) else ""


def sample(config, report, before, after):
    """Keep counter values usable even when loss itself is critical."""
    result = dict(schema_version=1, interface=config.interface,
                  sampled_ms=time.time_ns() // 1_000_000, available=False)
    checks = {c["id"]: c for c in report["checks"]}
    required = ("configuration", "service", "process", "interface", "suricata_socket",
                "capture_interface", "capture_mode")
    if (not before or before != after or report["mode"] != "ids"
            or any(checks.get(k, {}).get("status") != "healthy" for k in required)
            or checks["capture_interface"]["observed"] != [config.interface]
            or checks["capture_mode"]["observed"] not in ("AF_PACKET", "AF_PACKET_DEV")):
        return result
    loss = checks.get("packet_loss", {})
    data = loss.get("observed")
    if (loss.get("status") not in ("healthy", "degraded", "critical") or not isinstance(data, dict)
            or data.get("source") not in ("iface-stat", "dump-counters")
            or any(type(data.get(k)) is not int for k in ("packets", "drops"))
            or not 0 <= data["drops"] <= data["packets"] <= 2**53 - 1):
        return result
    result.update(available=True, epoch=hashlib.sha256(before.encode("ascii")).hexdigest(),
                  packets=data["packets"], drops=data["drops"], source=data["source"],
                  warning=config.thresholds.packet_drop_warning_percent,
                  critical=config.thresholds.packet_drop_critical_percent)
    return result


def _send(target, delivery, key, body):
    context = ssl.create_default_context(cafile=str(delivery.ca_file) if delivery.ca_file else None)
    conn = http.client.HTTPSConnection(target.hostname, target.port or 443, context=context,
                                       timeout=min(delivery.timeout_seconds, 4))
    try:
        conn.request("POST", CAPTURE_PATH, body=json.dumps(body, allow_nan=False, separators=(",", ":")).encode("ascii"),
                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise MonitorDeliveryError(f"SEC//OPS rejected capture report (HTTP {response.status}).")
        raw = response.read(1025)
        if (response.headers.get_content_type() != "application/json" or len(raw) > 1024
                or json.loads(raw) != {"status": "accepted", "interface": body["interface"],
                                       "sampled_ms": body["sampled_ms"]}):
            raise MonitorDeliveryError("Unexpected capture report confirmation.")
    finally:
        conn.close()


def send_capture(paths: MeercataPaths, health_factory=HealthService.from_paths):
    """No enqueue or replay. A later observation replaces a missed report."""
    try:
        config = load_health_config(paths)
        if config.mode != "ids":
            raise MonitorDeliveryError("Capture reporting requires passive IDS mode.")
        delivery = load_delivery_config(paths)
        target = _target(delivery.endpoint)
        production = paths == MeercataPaths.production()
        if delivery.ca_file:
            _validate_ca_file(delivery.ca_file, production=production)
        key = _read_token(delivery.token_file, production=production)
        if not KEY.fullmatch(key):
            raise MonitorDeliveryError("Capture reporting requires a paired SEC//OPS key.")
        before = _invocation(config.systemd_unit)
        report = health_factory(paths).collect().to_dict()
        body = sample(config, report, before, _invocation(config.systemd_unit))
        # Opt in for one exact HTTPS destination. Re-pairing elsewhere must not
        # silently disclose local network settings to a new receiver.
        share = os.environ.get("MEERCATA_CAPTURE_NETWORK_ENDPOINT") == delivery.endpoint
        if share:
            network = network_snapshot(config.interface)
            if network is not None:
                body["network"] = network
        if load_health_config(paths) != config or load_delivery_config(paths) != delivery:
            raise MonitorDeliveryError("Sensor settings changed during sampling.")
        _send(target, delivery, key, body)
        result = {"status": "reported", "interface": config.interface, "available": body["available"]}
        if share:
            result["network_reported"] = "network" in body
        return result
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise MonitorDeliveryError(f"Capture report unavailable ({type(exc).__name__}).") from None
