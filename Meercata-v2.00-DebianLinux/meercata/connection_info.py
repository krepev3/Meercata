"""Connection details with an explicit root-only token reveal; no queue access."""
from __future__ import annotations

import socket
import os
from urllib.parse import urlsplit

from meercata.errors import MonitorDeliveryError
from meercata.health_config import _read_config
from meercata.monitor_delivery import load_delivery_config, _read_token
from meercata.paths import MeercataPaths


def connection_info(paths: MeercataPaths, *, show_token: bool = False) -> dict[str, object]:
    if show_token and os.geteuid() != 0:
        raise MonitorDeliveryError("API key reveal requires a root terminal")
    raw = _read_config(paths.controller_config_file)
    if type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise MonitorDeliveryError("configuration schema_version must be integer 1")
    result = {"schema_version": 1, "status": "unconfigured", "configured": False,
              "sender_hostname": socket.gethostname(), "endpoint": None, "hostname": None,
              "port": None, "path": None, "scheme": None,
              "authentication": {"method": "bearer", "token": "[hidden]", "token_file": None},
              "tls": {"verification": True, "trust_store": None, "ca_file": None},
              "reachability": "not-checked"}
    if "monitor_delivery" not in raw:
        return result
    config = load_delivery_config(paths)
    target = urlsplit(config.endpoint)
    result.update(status="configured", configured=True, endpoint=config.endpoint,
                  hostname=target.hostname, port=target.port or 443, path=target.path,
                  scheme=target.scheme,
                  authentication={"method": "bearer", "token": (
                                      _read_token(config.token_file, production=paths == MeercataPaths.production())
                                      if show_token else "[hidden]"),
                                  "token_file": str(config.token_file)},
                  tls={"verification": True, "trust_store": "private-ca" if config.ca_file else "system",
                       "ca_file": str(config.ca_file) if config.ca_file else None})
    return result


def render_connection(value: dict[str, object]) -> str:
    def text(item):
        return "".join(c if ord(c) >= 32 and not 127 <= ord(c) <= 159
                       else f"\\u{ord(c):04x}" for c in str(item))
    if not value["configured"]:
        return "API connection: not configured\nConfigure [monitor_delivery] in meercata.toml."
    auth, tls = value["authentication"], value["tls"]
    rows = [("API connection", "configured"), ("API endpoint", value["endpoint"]),
            ("API hostname", value["hostname"]), ("API port", value["port"]),
            ("API path", value["path"]), ("Meercata hostname", value["sender_hostname"]),
            ("Authentication", "Bearer token"), ("API key", auth["token"]),
            ("Credential file", auth["token_file"]),
            ("TLS verification", "enabled"), ("CA trust", tls["ca_file"] or "system trust store"),
            ("Live reachability", "not checked. Use meercata alert-delivery pair test")]
    return "\n".join(label + ": " + text(item) for label, item in rows)
