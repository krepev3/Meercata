"""Local end-to-end EVE-to-HTTPS outage and retry qualification."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from meercata import __version__
from meercata.alert_delivery import AlertForwarder
from meercata.errors import MonitorDeliveryError, QualificationError
from meercata.monitor_delivery import DeliveryConfig, DeliveryOutbox, HttpsDeliveryTransport
from meercata.monitor_tls_qualifier import _Collector, _CollectorState, _generate_pki, _passed
from meercata.paths import MeercataPaths


def qualify() -> dict:
    checks = []
    with tempfile.TemporaryDirectory(prefix="meercata-alert-delivery-") as directory:
        root = Path(directory)
        pki = _generate_pki(root / "pki", serial=2701, name="Dev27 local alert collector")
        paths = MeercataPaths.isolated(root / "sensor")
        paths.config_dir.mkdir(parents=True)
        paths.monitor_delivery_token_dir.mkdir()
        token = "dev27-local-test-token-0000000000"
        paths.monitor_delivery_token_file.write_text(token + "\n")
        paths.monitor_delivery_token_file.chmod(0o640)
        ca = paths.monitor_delivery_token_dir / "collector-ca.pem"
        ca.write_bytes(pki["ca_cert"].read_bytes())
        ca.chmod(0o644)
        paths.suricata_log_dir.mkdir(parents=True)
        eve = paths.suricata_log_dir / "eve.json"
        eve.touch()
        remote = _CollectorState(token)
        clock = [1_800_000_000]
        with _Collector(remote, pki["server_cert"], pki["server_key"]) as collector:
            port = collector.port
            endpoint = f"https://localhost:{port}/v1/meercata-events"
            paths.controller_config_file.write_text(
                f'schema_version=1\n[health]\nmode="ids"\ninterface="eth0"\neve_path="{eve}"\n'
                f'[monitor_delivery]\nendpoint="{endpoint}"\ntoken_file="{paths.monitor_delivery_token_file}"\n'
                f'ca_file="{ca}"\ntimeout_seconds=1\nbase_retry_seconds=1\nmax_retry_seconds=2\n'
                'max_attempts=3\n[alert_forwarding]\nmax_priority=2\n'
            )
            box = DeliveryOutbox(paths, channel="alerts", wall_clock=lambda: clock[0])
            forwarder = AlertForwarder(paths, outbox=box, wall_clock=lambda: clock[0])
            initialized = forwarder.collect()
            for priority in range(1, 5):
                _append(eve, priority)
            collected = forwarder.collect()
            sent = box.deliver()
            priorities = sorted(event["alert"]["severity"] for event in remote.events.values())
            checks.append(_passed("alerts.filter-and-tls", {
                "initialized_at_eof": initialized["status"] == "initialized-at-eof",
                "p1_p2_only": priorities == [1, 2], "two_delivered": sent["delivered"] == collected["queued"] == 2,
                "metadata_only": all("payload" not in event["alert"] for event in remote.events.values()),
            }))
            checks.append(_passed("alerts.restart-checkpoint", {
                "no_replay": AlertForwarder(paths, outbox=box).collect()["queued"] == 0,
                "separate_health_queue": not paths.monitor_state_dir.exists(),
            }))
            _append(eve, 1)
            forwarder.collect()
            # The collector accepts, then the local receipt write fails. Resend
            # must carry the same ID so the collector creates no second event.
            with patch("meercata.monitor_delivery._append_receipt", side_effect=MonitorDeliveryError("simulated receipt interruption")):
                try:
                    box.deliver()
                except MonitorDeliveryError:
                    pass
                else:
                    raise QualificationError("receipt interruption was not exercised")
            before = len(remote.events)
            resent = box.deliver()
            checks.append(_passed("alerts.acknowledgement-loss", {
                "resent_once": resent["delivered"] == 1,
                "collector_deduplicated": len(remote.events) == before and remote.duplicates == 1,
            }))
            before = remote.requests
            result = HttpsDeliveryTransport().send(
                DeliveryConfig(f"https://127.0.0.1:{port}/v1/meercata-events", paths.monitor_delivery_token_file,
                               timeout_seconds=1, ca_file=ca), token, "f" * 64, {"test": "hostname"},
            )
            checks.append(_passed("alerts.tls-identity", {
                "wrong_hostname_refused": not result.delivered and remote.requests == before,
            }))

        _append(eve, 2)
        forwarder.collect()
        unavailable = box.deliver()
        restarted = DeliveryOutbox(paths, channel="alerts", wall_clock=lambda: clock[0])
        deferred = restarted.deliver()
        checks.append(_passed("alerts.outage-durable-backoff", {
            "retry_preserved": unavailable["retried"] == 1 and restarted.health()["retrying"] == 1,
            "restart_honors_backoff": deferred["attempted"] == 0,
        }))
        clock[0] += 1
        with _Collector(remote, pki["server_cert"], pki["server_key"], port=port):
            recovered = restarted.deliver()
            checks.append(_passed("alerts.outage-recovery", {
                "queued_alert_delivered": recovered["delivered"] == 1,
                "queue_healthy": restarted.health()["status"] == "healthy",
            }))
            remote.token = "dev27-rotated-token-000000000000"
            _append(eve, 1)
            forwarder.collect()
            rejected = restarted.deliver()
            dead = restarted.dead_letters(1)[0]
            checks.append(_passed("alerts.credential-rejection", {
                "preserved_dead_letter": rejected["dead_lettered"] == 1,
                "operator_visible_critical": restarted.health()["status"] == "critical",
            }))
            paths.monitor_delivery_token_file.write_text(remote.token + "\n")
            restarted.retry_dead_letter(dead["event_id"])
            restored = restarted.deliver()
            checks.append(_passed("alerts.operator-retry", {
                "credential_reread": restored["delivered"] == 1,
                "original_identity_retained": dead["event_id"] in remote.events,
                "queue_healthy": restarted.health()["status"] == "healthy",
            }))
        files = [forwarder.state_file, restarted.locations.receipts_file]
        checks.append(_passed("alerts.local-data", {
            "private_files": all(path.stat().st_mode & 0o777 == 0o600 for path in files),
            "tokens_absent": all(token not in path.read_text() and remote.token not in path.read_text() for path in files),
        }))
        accepted = len(remote.events)
    return {
        "schema_version": 1, "project_version": __version__, "status": "alert-delivery-local-qualified",
        "source_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in (Path(__file__), Path(__file__).with_name("alert_delivery.py"),
                                       Path(__file__).with_name("monitor_delivery.py"))},
        "checks": checks, "collector_unique_events": accepted,
        "limitations": [
            "Synthetic EVE metadata and a disposable local HTTPS collector; no production destination contacted.",
            "Real collector authorization, availability and operator notification routing remain unqualified.",
            "Installed systemd operation, full-ruleset traffic capacity and long-duration soak remain separate gates.",
        ],
    }


def _append(eve: Path, priority: int) -> None:
    value = {
        "event_type": "alert", "timestamp": "2026-12-08T00:00:00+0000", "in_iface": "eth0",
        "src_ip": "192.0.2.1", "dest_ip": "198.51.100.1", "proto": "ICMP",
        "payload": "test payload must not be forwarded",
        "alert": {"signature_id": 9902700 + priority, "severity": priority, "signature": "local delivery test"},
    }
    with eve.open("a") as source:
        source.write(json.dumps(value) + "\n")


if __name__ == "__main__":
    print(json.dumps(qualify(), indent=2, sort_keys=True))
