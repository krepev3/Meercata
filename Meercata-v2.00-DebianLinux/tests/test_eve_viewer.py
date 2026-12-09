import json
import os

import pytest

from meercata import eve_viewer
from meercata.eve_viewer import follow_eve, format_event, recent_alerts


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


def write_events(path, events):
    path.write_text("".join(json.dumps(event) + "\n" for event in events))


def test_history_returns_last_matching_alerts_in_file_order_without_writing(tmp_path):
    path = tmp_path / "eve.json"
    first, second = alert(1), alert(2)
    second["flow_id"] = 123
    second["src_ip"] = "192.0.2.1"
    write_events(path, [alert(1), {"event_type": "stats"}, alert(1, "other0"),
                        first, alert(4), second, alert(True), alert(None)])
    before = path.read_bytes()
    value = recent_alerts(path, "eth1", limit=2, max_priority=2)
    assert value == {
        "schema_version": 1, "interface": "eth1", "events": [first, second],
        "count": 2, "limit": 2, "max_priority": 2, "scan_limited": False,
        "scanned_bytes": len(before), "scan_limit_bytes": eve_viewer.MAX_RECENT_SCAN_BYTES,
    }
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("priority,selected", [(1, True), (2, True), (3, False),
                                               (4, False), (True, False), (None, False), (0, False)])
def test_priority_filter_is_cumulative_and_rejects_unknown_values(priority, selected):
    assert (format_event(alert(priority), "eth1", color=False, max_priority=2) is not None) == selected


def test_priority_filter_preserves_capture_statistics():
    event = {"event_type": "stats", "stats": {"capture": {"kernel_packets": 42, "kernel_drops": 1}}}
    assert "STATS" in format_event(event, "eth1", color=False, max_priority=1)


@pytest.mark.parametrize("kwargs", [{"limit": 0}, {"limit": 101}, {"limit": True},
                                    {"max_priority": 0}, {"max_priority": 5},
                                    {"max_priority": True}, {"max_priority": "2"}])
def test_invalid_history_filters_fail_before_opening_a_log(tmp_path, kwargs):
    with pytest.raises(ValueError):
        recent_alerts(tmp_path / "absent", "eth1", **kwargs)


def test_history_ignores_partial_oversized_malformed_and_nonfinite_lines(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    valid = json.dumps(alert()).encode()
    path.write_bytes(
        b"not-json\n[]\n" + b"x" * 500 + valid + b"\n"
        + b'{"event_type":"alert","in_iface":"eth1","alert":{},"n":NaN}\n'
        + b'{"event_type":"alert","in_iface":"eth1","alert":{},"n":1e400}\n'
        + b"[" * 1500 + b"]" * 1500 + b"\n"
        + valid + b"\n" + valid
    )
    monkeypatch.setattr(eve_viewer, "MAX_EVE_LINE_BYTES", 200)
    assert recent_alerts(path, "eth1")["events"] == [alert()]


@pytest.mark.parametrize("boundary", ["inside", "newline"])
def test_history_bounds_scan_and_handles_leading_boundary(tmp_path, monkeypatch, boundary):
    path = tmp_path / "eve.json"
    line = json.dumps(alert()).encode() + b"\n"
    if boundary == "inside":
        # A JSON-looking suffix of an older, invalid line is not a new event.
        path.write_bytes(b"prefix" + line + line)
        budget = len(line) * 2
    else:
        path.write_bytes(b"older\n" + line)
        budget = len(line)
    monkeypatch.setattr(eve_viewer, "MAX_RECENT_SCAN_BYTES", budget)
    value = recent_alerts(path, "eth1")
    assert value["events"] == [alert()]
    assert value["scan_limited"] is True
    assert value["scanned_bytes"] == value["scan_limit_bytes"] == budget


def test_history_does_not_include_concurrent_appends(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    write_events(path, [alert(1)])
    original_open = eve_viewer._open_eve

    class AppendingSource:
        def __enter__(self):
            self.source = original_open(path)
            return self

        def __exit__(self, *args):
            self.source.close()

        def __getattr__(self, name):
            return getattr(self.source, name)

        def readline(self, size):
            with path.open("a") as out:
                out.write(json.dumps(alert(2)) + "\n")
            return self.source.readline(size)

    monkeypatch.setattr(eve_viewer, "_open_eve", lambda _path: AppendingSource())
    assert recent_alerts(path, "eth1")["events"] == [alert(1)]
    assert path.read_text().count("event_type") == 2


@pytest.mark.parametrize("kind", ["symlink", "parent-symlink", "fifo", "directory"])
def test_history_refuses_nonregular_or_symlinked_logs(tmp_path, kind):
    original = tmp_path / "original"
    original.mkdir()
    (original / "eve.json").write_text(json.dumps(alert()) + "\n")
    path = tmp_path / "eve.json"
    if kind == "symlink":
        path.symlink_to(original / "eve.json")
    elif kind == "parent-symlink":
        (tmp_path / "link").symlink_to(original, target_is_directory=True)
        path = tmp_path / "link" / "eve.json"
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()
    with pytest.raises((OSError, ValueError)):
        recent_alerts(path, "eth1")


def test_follow_skips_nonfinite_json_before_a_valid_event(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.touch()

    def append(_delay):
        with path.open("a") as out:
            out.write('{"n":Infinity}\n{"n":1e400}\n' + json.dumps(alert()) + "\n")

    monkeypatch.setattr(eve_viewer.time, "sleep", append)
    events = follow_eve(path)
    try:
        assert next(events) == alert()
    finally:
        events.close()
