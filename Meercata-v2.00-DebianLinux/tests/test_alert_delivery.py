from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from meercata.alert_delivery import AlertForwarder
from meercata.cli import main
from meercata.errors import MonitorDeliveryError
from meercata.monitor_delivery import DeliveryConfig, DeliveryOutbox, DeliveryResult
from meercata.paths import MeercataPaths


def setup_source(root: Path, *, priority: int = 2) -> tuple[MeercataPaths, Path]:
    paths = MeercataPaths.isolated(root)
    paths.config_dir.mkdir(parents=True)
    paths.suricata_log_dir.mkdir(parents=True)
    eve = paths.suricata_log_dir / "eve.json"
    eve.write_bytes(b"")
    paths.controller_config_file.write_text(
        'schema_version = 1\n[health]\nmode = "ids"\ninterface = "eth0"\n'
        f'eve_path = "{eve}"\n[alert_forwarding]\nmax_priority = {priority}\n'
    )
    paths.monitor_delivery_token_dir.mkdir()
    paths.monitor_delivery_token_file.write_text("test-token-00000000000000000000\n")
    paths.monitor_delivery_token_file.chmod(0o640)
    return paths, eve


def alert(priority: int = 1, interface: str = "eth0", **extra: object) -> dict:
    return {
        "timestamp": "2026-12-08T00:00:00.000000+0000", "event_type": "alert",
        "in_iface": interface, "src_ip": "192.0.2.1", "dest_ip": "198.51.100.2",
        "src_port": 1234, "dest_port": 443, "proto": "TCP",
        "alert": {"signature_id": 9902701, "severity": priority,
                  "signature": "local test", "category": "test", "action": "allowed"},
        **extra,
    }


def append(eve: Path, *values: dict) -> None:
    with eve.open("ab") as source:
        for value in values:
            source.write(json.dumps(value).encode() + b"\n")


class Transport:
    def __init__(self, *results: DeliveryResult):
        self.results = list(results)
        self.ids: list[str] = []

    def send(self, config, token, event_id, event):
        self.ids.append(event_id)
        return self.results.pop(0) if self.results else DeliveryResult(True, False, "accepted", 202)


def outbox(paths: MeercataPaths, transport=None, clock=lambda: 1_800_000_000, **changes) -> DeliveryOutbox:
    config = DeliveryConfig("https://collector.example.test/v1/events", paths.monitor_delivery_token_file,
                            base_retry_seconds=1, max_retry_seconds=2, **changes)
    return DeliveryOutbox(paths, channel="alerts", config_loader=lambda _: config,
                         transport=transport or Transport(), wall_clock=clock)


def test_first_run_skips_history_then_filters_interface_priority_and_payload(tmp_path):
    paths, eve = setup_source(tmp_path)
    append(eve, alert())
    forwarder = AlertForwarder(paths)
    assert forwarder.collect()["status"] == "initialized-at-eof"
    append(eve, alert(1, payload="not exported", http={"password": "secret"}), alert(2), alert(3), alert(4), alert(1, "eth1"))
    assert forwarder.collect()["queued"] == 2
    state = forwarder.status()
    assert state["delivery"]["pending"] == 2
    events = [json.loads(p.read_text())["event"] for p in sorted(forwarder.outbox.locations.outbox_dir.iterdir())]
    assert [e["alert"]["severity"] for e in events] == [1, 2]
    assert "secret" not in json.dumps(events) and "payload" not in json.dumps(events)
    assert AlertForwarder(paths).collect()["queued"] == 0
    assert not paths.monitor_state_dir.exists()


def test_distinct_identical_alerts_keep_separate_event_ids(tmp_path):
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect()
    append(eve, alert(), alert())
    assert forwarder.collect()["queued"] == 2
    ids = [json.loads(p.read_text())["event_id"] for p in forwarder.outbox.locations.outbox_dir.iterdir()]
    assert len(set(ids)) == 2


def test_real_process_kill_after_enqueue_recovers_without_replaying_delivery(tmp_path):
    paths, eve = setup_source(tmp_path)
    AlertForwarder(paths).collect()
    append(eve, alert())
    script = '''
import os, signal, sys
from pathlib import Path
from meercata.paths import MeercataPaths
from meercata.alert_delivery import AlertForwarder
from meercata.monitor_delivery import DeliveryOutbox
paths = MeercataPaths.isolated(Path(sys.argv[1]))
box = DeliveryOutbox(paths, channel="alerts")
ensure = box.ensure
def kill(event):
    ensure(event)
    os.kill(os.getpid(), signal.SIGKILL)
box.ensure = kill
AlertForwarder(paths, outbox=box).collect()
'''
    result = subprocess.run([sys.executable, "-c", script, str(tmp_path)], capture_output=True)
    assert result.returncode == -9, result.stderr.decode()
    transport = Transport()
    box = outbox(paths, transport)
    assert box.deliver()["delivered"] == 1
    forwarder = AlertForwarder(paths, outbox=box)
    assert forwarder.collect()["queued"] == 0
    assert forwarder.status()["checkpoint"]["sequence"] == 1
    assert box.deliver()["attempted"] == 0
    assert len(transport.ids) == 1


def test_rotation_drains_old_file_before_current(tmp_path):
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect()
    append(eve, alert(1))
    eve.rename(eve.with_name("eve.json.1"))
    eve.touch()
    append(eve, alert(2))
    assert forwarder.collect()["queued"] == 2
    events = [json.loads(p.read_text())["event"] for p in sorted(forwarder.outbox.locations.outbox_dir.iterdir())]
    assert [e["alert"]["severity"] for e in events] == [1, 2]


@pytest.mark.parametrize("change", ["truncate", "missing", "second-rotation", "source-config"])
def test_source_gap_is_visible_until_explicit_resync(tmp_path, change):
    paths, eve = setup_source(tmp_path)
    append(eve, alert())
    forwarder = AlertForwarder(paths)
    forwarder.collect()
    if change == "truncate":
        eve.write_bytes(b"\n")
    elif change == "missing":
        eve.unlink(); eve.write_bytes(b"\n")
    elif change == "second-rotation":
        eve.rename(eve.with_name("eve.json.2")); eve.write_bytes(b"\n")
    else:
        paths.controller_config_file.write_text(paths.controller_config_file.read_text().replace('interface = "eth0"', 'interface = "eth1"'))
    with pytest.raises(MonitorDeliveryError, match="resync"):
        forwarder.collect()
    assert forwarder.resync()["gap_count"] == 1
    assert forwarder.collect()["queued"] == 0


def test_rotated_budget_split_revisits_the_complete_record_without_a_gap(tmp_path, monkeypatch):
    import meercata.alert_delivery as module
    paths, eve = setup_source(tmp_path, priority=3)
    f = AlertForwarder(paths)
    f.collect()
    append(eve, alert(1))
    boundary = eve.stat().st_size
    append(eve, alert(3))
    old = eve.rename(eve.with_name("eve.json.1"))
    append(eve, alert(2))
    monkeypatch.setattr(module, "MAX_SCAN_BYTES", boundary + 20)
    first = f.collect()
    assert first["scanned_bytes"] == boundary + 20 and first["queued"] == 1
    cursor = f.status()["checkpoint"]["cursor"]
    assert cursor["inode"] == old.stat().st_ino and cursor["offset"] == boundary
    assert f.collect()["queued"] == 1
    assert f.collect()["queued"] == 1
    assert f.collect()["queued"] == 0
    assert f.status()["checkpoint"]["gap_count"] == 0
    events = [json.loads(p.read_bytes())["event"] for p in sorted(f.outbox.locations.outbox_dir.iterdir())]
    assert [item["alert"]["severity"] for item in events] == [1, 3, 2]
    assert [item["source"]["offset"] for item in events] == [0, boundary, 0]


def test_real_unterminated_rotated_record_still_requires_review(tmp_path):
    paths, eve = setup_source(tmp_path)
    f = AlertForwarder(paths)
    f.collect()
    eve.write_bytes(b'{"event_type":"alert"')
    eve.rename(eve.with_name("eve.json.1"))
    append(eve, alert())
    before = f.status()["checkpoint"]
    with pytest.raises(MonitorDeliveryError, match="rotated EVE ends"):
        f.collect()
    assert f.status()["checkpoint"] == before


def test_partial_line_waits_and_initial_partial_history_is_skipped(tmp_path):
    paths, eve = setup_source(tmp_path)
    eve.write_bytes(b'{"historical":')
    forwarder = AlertForwarder(paths)
    forwarder.collect()
    with eve.open("ab") as source:
        source.write(b'1}\n')
    payload = json.dumps(alert()).encode()
    with eve.open("ab") as source:
        source.write(payload[:30])
    assert forwarder.collect()["queued"] == 0
    with eve.open("ab") as source:
        source.write(payload[30:] + b"\n")
    assert forwarder.collect()["queued"] == 1


def test_malformed_oversized_and_nonfinite_lines_are_skipped_boundedly(tmp_path, monkeypatch):
    import meercata.alert_delivery as module
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect()
    monkeypatch.setattr(module, "MAX_EVE_LINE_BYTES", 1024)
    monkeypatch.setattr(module, "MAX_SCAN_BYTES", 1500)
    with eve.open("ab") as source:
        source.write(b'{"broken":\n' + b'x' * 3000 + b'\n' + b'{"nan":NaN}\n')
    append(eve, alert())
    total = 0
    for _ in range(4):
        result = forwarder.collect()
        assert result["scanned_bytes"] <= 1500
        total += result["queued"]
    assert total == 1


def test_queue_pressure_keeps_intent_and_resumes_after_delivery(tmp_path, monkeypatch):
    import meercata.monitor_delivery as module
    paths, eve = setup_source(tmp_path)
    box = outbox(paths)
    forwarder = AlertForwarder(paths, outbox=box)
    forwarder.collect()
    append(eve, alert(), alert())
    monkeypatch.setattr(module, "MAX_OUTBOX_ITEMS", 1)
    with pytest.raises(MonitorDeliveryError, match="full"):
        forwarder.collect()
    assert forwarder.status()["checkpoint"]["pending"] is not None
    assert box.deliver()["delivered"] == 1
    assert forwarder.collect()["queued"] == 0
    assert box.deliver()["delivered"] == 1
    assert forwarder.status()["checkpoint"]["sequence"] == 2


def test_source_failure_does_not_block_previously_queued_delivery(tmp_path):
    paths, eve = setup_source(tmp_path)
    box = outbox(paths)
    forwarder = AlertForwarder(paths, outbox=box)
    forwarder.collect()
    append(eve, alert()); forwarder.collect()
    eve.unlink()
    result = forwarder.run()
    assert result["exit_code"] == 3
    assert result["delivery"]["delivered"] == 1


def test_outage_exhaustion_and_explicit_retry_preserve_original_identity(tmp_path):
    paths, eve = setup_source(tmp_path)
    now = [1_800_000_000]
    transport = Transport(DeliveryResult(False, True, "transport-error"), DeliveryResult(False, True, "remote-retryable", 503))
    box = outbox(paths, transport, lambda: now[0], max_attempts=2)
    forwarder = AlertForwarder(paths, outbox=box, wall_clock=lambda: now[0])
    forwarder.collect(); append(eve, alert()); forwarder.collect()
    assert box.deliver()["retried"] == 1
    assert box.health()["status"] == "degraded"
    assert box.deliver()["attempted"] == 0
    now[0] += 1
    assert box.deliver()["dead_lettered"] == 1
    assert box.health()["status"] == "critical"
    event_id = box.dead_letters(1)[0]["event_id"]
    assert box.retry_dead_letter(event_id)["status"] == "requeued"
    assert box.deliver()["delivered"] == 1
    assert set(transport.ids) == {event_id}
    assert box.health()["status"] == "healthy"


def test_interrupted_dead_letter_retry_is_reconciled_on_next_delivery(tmp_path, monkeypatch):
    import meercata.monitor_delivery as module
    paths, eve = setup_source(tmp_path)
    box = outbox(paths, Transport(DeliveryResult(False, False, "remote-rejected", 401)))
    forwarder = AlertForwarder(paths, outbox=box)
    forwarder.collect(); append(eve, alert()); forwarder.collect(); box.deliver()
    event_id = box.dead_letters(1)[0]["event_id"]
    original = module._atomic_json_write
    def crash(path, value):
        if path.parent == box.locations.outbox_dir:
            raise RuntimeError("killed before retry move")
        return original(path, value)
    monkeypatch.setattr(module, "_atomic_json_write", crash)
    with pytest.raises(RuntimeError):
        box.retry_dead_letter(event_id)
    monkeypatch.setattr(module, "_atomic_json_write", original)
    assert outbox(paths).deliver()["delivered"] == 1


@pytest.mark.parametrize("priority", [0, 5, True, "1"])
def test_invalid_priority_is_rejected(tmp_path, priority):
    paths, eve = setup_source(tmp_path)
    paths.controller_config_file.write_text(paths.controller_config_file.read_text().replace('max_priority = 2', 'max_priority = ' + json.dumps(priority)))
    with pytest.raises(MonitorDeliveryError, match="max_priority"):
        AlertForwarder(paths).collect()


def test_symlink_source_and_corrupt_checkpoint_are_refused(tmp_path):
    paths, eve = setup_source(tmp_path)
    original = eve.with_name("other.json")
    eve.rename(original); eve.symlink_to(original)
    with pytest.raises(OSError):
        AlertForwarder(paths).collect()
    eve.unlink(); original.rename(eve)
    forwarder = AlertForwarder(paths); forwarder.collect()
    forwarder.state_file.write_text('{}')
    with pytest.raises(MonitorDeliveryError, match="checkpoint"):
        forwarder.collect()


def test_cli_commands_use_separate_delivery_stream_and_resync_requires_ack(tmp_path):
    paths, eve = setup_source(tmp_path)
    output = io.StringIO()
    assert main(['alert-delivery', 'collect', '--json'], paths=paths, stdout=output) == 0
    assert json.loads(output.getvalue())["status"] == "initialized-at-eof"
    append(eve, alert())
    assert main(['alert-delivery', 'collect'], paths=paths, stdout=io.StringIO()) == 0
    assert main(['alert-delivery', 'health', '--json'], paths=paths, stdout=io.StringIO()) == 0
    with pytest.raises(SystemExit) as caught:
        main(['alert-delivery', 'resync'], paths=paths)
    assert caught.value.code == 2
    assert main(['alert-delivery', 'resync', '--acknowledge-gap'], paths=paths, stdout=io.StringIO()) == 0
    assert main(['alert-delivery', 'retry', '../anything'], paths=paths, stderr=io.StringIO()) == 3


def test_monitor_channel_rejects_alert_events(tmp_path):
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect(); append(eve, alert()); forwarder.collect()
    envelope = json.loads(next(forwarder.outbox.locations.outbox_dir.iterdir()).read_text())
    with pytest.raises(MonitorDeliveryError, match="channel"):
        DeliveryOutbox(paths).ensure(envelope["event"])


def test_local_tls_qualification_and_event_outputs_conform_to_schemas(tmp_path):
    import jsonschema
    from meercata.alert_delivery_qualifier import qualify
    root = Path(__file__).parents[1]
    report = qualify()
    jsonschema.validate(report, json.loads((root / 'schemas/alert-delivery-qualification-v1.schema.json').read_text()))
    paths, eve = setup_source(tmp_path)
    box = outbox(paths, Transport(DeliveryResult(False, False, "remote-rejected", 401)))
    forwarder = AlertForwarder(paths, outbox=box)
    forwarder.collect(); append(eve, alert()); forwarder.collect()
    envelope = json.loads(next(box.locations.outbox_dir.iterdir()).read_text())
    jsonschema.validate(envelope['event'], json.loads((root / 'schemas/ids-alert-delivery-v1.schema.json').read_text()))
    box.deliver()
    jsonschema.validate(box.dead_letters(1), json.loads((root / 'schemas/monitor-delivery-v1.schema.json').read_text()))


def test_receipt_limit_preserves_queue_and_recovers_after_rotation(tmp_path, monkeypatch):
    import meercata.monitor_delivery as module
    paths, eve = setup_source(tmp_path)
    box = outbox(paths)
    forwarder = AlertForwarder(paths, outbox=box)
    forwarder.collect(); append(eve, alert(), alert()); forwarder.collect()
    monkeypatch.setattr(module, 'MAX_RECEIPTS', 1)
    with pytest.raises(MonitorDeliveryError, match='rotation'):
        box.deliver()
    assert box.status()['pending'] == 1
    assert len(box.locations.receipts_file.read_text().splitlines()) == 1
    box.locations.receipts_file.rename(box.locations.receipts_file.with_suffix('.jsonl.1'))
    assert box.deliver()['delivered'] == 1


def test_delivery_work_budget_retains_unattempted_alerts(tmp_path, monkeypatch):
    import meercata.monitor_delivery as module
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect(); append(eve, alert(), alert()); forwarder.collect()
    box = outbox(paths)
    box.delivery_budget_seconds = 20
    ticks = iter([100, 121])
    monkeypatch.setattr(module.time, 'monotonic', lambda: next(ticks))
    result = box.deliver()
    assert result['delivered'] == result['pending'] == 1


def test_collection_line_limit_resumes_without_gaps(tmp_path, monkeypatch):
    import meercata.alert_delivery as module
    paths, eve = setup_source(tmp_path)
    forwarder = AlertForwarder(paths)
    forwarder.collect(); append(eve, alert(), alert(), alert())
    monkeypatch.setattr(module, 'MAX_SCAN_LINES', 1)
    for sequence in range(1, 4):
        result = forwarder.collect()
        assert result['queued'] == 1 and result['sequence'] == sequence
    assert forwarder.collect()['queued'] == 0
