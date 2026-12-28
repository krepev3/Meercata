"""Run real Linux session locks and terminal waits against a private fixture."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import pty
import select
import subprocess
import sys

import pytest

from meercata import update_sessions as sessions


@pytest.fixture
def gate(monkeypatch, tmp_path):
    path = tmp_path / "leases"
    path.touch(mode=0o644)
    monkeypatch.setattr(sessions, "GATE", path)
    # Exercise real locks without needing a root-owned /run fixture.
    monkeypatch.setattr(sessions, "_open", lambda flags: os.open(path, flags))
    monkeypatch.setattr(sessions, "_session", None)
    yield path
    if sessions._session is not None:
        os.close(sessions._session)


@contextmanager
def client(gate, action):
    code = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from meercata import update_sessions as s
s._open = lambda flags: os.open(sys.argv[2], flags)
s.start_session()
print("started", flush=True)
""" + action
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", code,
                               str(Path(__file__).resolve().parents[1]), str(gate)],
                              stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                assert select.select([proc.stdout], [], [], 5)[0]
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(5)
    finally:
        os.close(master)
        os.close(slave)


@pytest.mark.parametrize("action", [
    "s.wait_for_input(sys.stdin)",
    "s.watch_sleep(90)",
    """from meercata.eve_viewer import follow_eve
path = Path(sys.argv[2]).with_name("eve.json")
path.touch()
next(follow_eve(path))""",
])
def test_other_sessions_close_and_new_clients_wait_for_upgrade(gate, action):
    sessions.start_session()
    with client(gate, action) as child:
        assert child.stdout.readline() == b"started\n"
        with sessions.exclusive(timeout=5):
            assert child.wait(3) == 0
            assert b"Closing this Meercata session" in child.stderr.read()
            with client(gate, "pass") as newcomer:
                assert newcomer.wait(3) != 0
                assert b"updating" in newcomer.stderr.read()
    sessions.checkpoint()
    with client(gate, "pass") as fresh:
        assert fresh.stdout.readline() == b"started\n"
        assert fresh.wait(3) == 0


def test_blocked_command_is_never_killed_and_timeout_releases_request(gate):
    sessions.start_session()
    with client(gate, "sys.stdin.readline()") as busy:
        assert busy.stdout.readline() == b"started\n"
        with pytest.raises(sessions.BusySession):
            with sessions.exclusive(timeout=0):
                pytest.fail("busy client should prevent installation")
        assert busy.poll() is None
        with client(gate, "pass") as fresh:
            assert fresh.wait(3) == 0
    # An aborted updater must still hold its original menu lease.
    with gate.open() as reader, pytest.raises(BlockingIOError):
        fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_gate_rejects_writable_or_symlink_file(tmp_path, monkeypatch):
    path = tmp_path / "unsafe"
    path.touch()
    path.chmod(0o666)
    monkeypatch.setattr(sessions, "GATE", path)
    with pytest.raises(PermissionError):
        sessions._open(os.O_RDONLY)
    link = tmp_path / "link"
    link.symlink_to(path)
    monkeypatch.setattr(sessions, "GATE", link)
    with pytest.raises(OSError):
        sessions._open(os.O_RDONLY)


def test_bootstrap_reports_only_other_installed_cli_processes(tmp_path, gate, monkeypatch):
    for pid, command in (
        ("71", b"/usr/bin/python3\0/usr/bin/meercata\0menu\0"),
        ("72", b"/usr/bin/sudo\0/usr/bin/meercata\0menu\0"),
        ("73", b"/usr/bin/python3\0-I\0/usr/bin/meercata\0alerts\0--watch\0"),
        ("74", b"/usr/bin/python3\0/usr/bin/other-tool\0"),
        (str(os.getpid()), b"/usr/bin/python3\0/usr/bin/meercata\0menu\0"),
    ):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "cmdline").write_bytes(command)
    assert set(sessions._legacy_clients(tmp_path)) == {"71", "73"}
    monkeypatch.setattr(sessions, "_legacy_clients", lambda: ["71"])
    with pytest.raises(sessions.BusySession, match="PID 71"):
        with sessions.exclusive():
            pytest.fail("must not install over a legacy menu")
