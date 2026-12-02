import json
import os

import pytest

from meercata import eve_viewer
from meercata.eve_viewer import follow_eve, format_event


def alert(priority=2, interface="eth1"):
    return {"event_type": "alert", "in_iface": interface, "timestamp": "08:22",
            "alert": {"severity": priority, "action": "allowed", "signature": "Test rule"}}


@pytest.mark.parametrize("priority,label,style", [
    (1, "P1 HIGH", "1;31"), (2, "P2 MEDIUM", "33"),
    (3, "P3 LOW", "36"), (4, "P4 INFO", "34"),
])
def test_priority_colors_and_plain_labels(priority, label, style):
    event = alert(priority)
    plain = format_event(event, "eth1", color=False)
    assert plain == f"08:22  ALERT [{label}]  allowed  Test rule"
    assert format_event(event, "eth1", color=True) == f"\033[{style}m{plain}\033[0m"


def test_unknown_priority_untrusted_fields_and_interface_filter():
    event = alert([])
    event["alert"]["signature"] = "\n\x1b[2J\u202e" + "x" * 400
    text = format_event(event, "eth1", color=True)
    assert "[UNKNOWN]" in text and text.endswith("…")
    assert all(ch.isprintable() for ch in text)
    assert format_event(event, "eth2", color=True) is None
    assert format_event({"event_type": "dns"}, "eth1", color=True) is None
    assert "[P7]" in format_event(alert(7), "eth1", color=True)


def test_capture_counters_are_neutral():
    event = {"event_type": "stats", "timestamp": "08:22",
             "stats": {"capture": {"kernel_packets": 42, "kernel_drops": 0}}}
    assert format_event(event, "eth1", color=True) == "08:22  STATS  packets=42  drops=0"
    event["stats"]["capture"]["kernel_drops"] = True
    assert format_event(event, "eth1", color=True) is None


def test_follows_partial_lines_rotation_gap_and_truncation(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_bytes(b'{"old":1}\n{"partial":')
    def append(data):
        with path.open("ab") as out:
            out.write(data)
    def new_file():
        path.write_bytes(b'{"rotated":2}\n')
    steps = iter([
        lambda: append(b'9}\nnot-json\n' + b'x' * 130 + b'\n{"fresh":'),
        lambda: append(b'1}\n'), lambda: path.rename(tmp_path / "eve.1"),
        new_file, lambda: path.write_bytes(b''), lambda: append(b'{"after":3}\n'),
    ])
    def advance(_delay):
        next(steps)()
    monkeypatch.setattr(eve_viewer, "MAX_EVE_LINE_BYTES", 100)
    monkeypatch.setattr(eve_viewer.time, "sleep", advance)
    events = follow_eve(path)
    try:
        assert next(events) == {"fresh": 1}
        assert next(events) == {"rotated": 2}
        assert next(events) == {"after": 3}
    finally:
        events.close()


def test_rotation_rejects_symlink_and_initial_fifo(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.touch()
    outside = tmp_path / "other"
    outside.write_text(json.dumps(alert()) + "\n")
    def replace(_delay):
        path.rename(tmp_path / "original")
        path.symlink_to(outside)
    monkeypatch.setattr(eve_viewer.time, "sleep", replace)
    with pytest.raises(OSError):
        next(follow_eve(path))
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        next(follow_eve(fifo))
