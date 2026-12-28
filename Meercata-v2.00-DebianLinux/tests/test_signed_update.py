from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
import shutil
import ssl
import subprocess
import threading

import pytest

from meercata import cli, update_sessions
from meercata import signed_update as update
import signed_repository_fixture as publisher

CURRENT = "2.0.0~dev30-1"
NEXT = "2.0.0~dev30-2"


class Terminal(StringIO):
    def isatty(self):
        return True


@pytest.fixture
def proposal(monkeypatch):
    calls = []
    row = {"Version": NEXT, "SHA256": "a" * 64}
    monkeypatch.setattr(update, "installed", lambda: CURRENT)
    monkeypatch.setattr(update, "check", lambda work: row)
    monkeypatch.setattr(update, "_download", lambda *args: calls.append("download") or Path("dummy"))
    monkeypatch.setattr(update, "_install", lambda *args: calls.append("install"))
    monkeypatch.setattr(update.os, "geteuid", lambda: 0)
    return calls, row


@pytest.mark.parametrize("version,reader,root,result,actions", [
    (CURRENT, Terminal("yes\n"), True, 0, []),
    ("2.0.0~dev29-5", Terminal("yes\n"), True, 3, []),
    (NEXT, Terminal("yes\n"), False, 0, []),
    (NEXT, StringIO("y\n"), True, 0, []),
    (NEXT, Terminal("\n"), True, 0, []),
    (NEXT, Terminal("no\n"), True, 0, []),
    (NEXT, Terminal("yes\n"), True, 0, ["download", "install"]),
])
def test_confirmation_and_version_policy(proposal, monkeypatch, version, reader, root, result, actions):
    calls, row = proposal
    row["Version"] = version
    monkeypatch.setattr(update.os, "geteuid", lambda: 0 if root else 1000)
    assert cli.main(["--update"], stdin=reader, stdout=Terminal(), stderr=StringIO()) == result
    assert calls == actions


def test_update_exclusive_and_exact(proposal):
    assert cli.main(["--update", "ids", "stop"]) == 2
    assert cli.main(["--update", "--update"]) == 2
    with pytest.raises(SystemExit):
        cli.main(["--up"])
    assert proposal[0] == []


def test_bootstrap_hash_mismatch(proposal):
    assert update.run_update(Terminal("y\n"), Terminal(), StringIO(), expected_digest="b" * 64) == 3
    assert proposal[0] == []


def test_missing_or_untrusted_key_stops_before_network(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "KEY", tmp_path / "archive.gpg")
    with pytest.raises(update.UpdateError, match="not configured"):
        update._trust_anchor()
    update.KEY.write_bytes(b"invalid")
    update.KEY.chmod(0o666)
    with pytest.raises(update.UpdateError, match="Unsafe"):
        update._trust_anchor()


@pytest.fixture
def machine(tmp_path, monkeypatch):
    lock = tmp_path / "lock"
    lock.touch()
    monkeypatch.setattr(update, "LOCK", lock)
    gate = tmp_path / "gate"
    gate.touch(mode=0o644)
    monkeypatch.setattr(update_sessions, "GATE", gate)
    monkeypatch.setattr(update_sessions, "_legacy_clients", lambda: [])
    config = tmp_path / "config"
    config.write_text('[health]\nmode="ids"\n')
    monkeypatch.setattr(update, "HEALTH_CONFIG", config)
    original = update.os.fstat
    from types import SimpleNamespace
    def stat(fd):
        st = original(fd)
        return SimpleNamespace(st_uid=0, st_mode=st.st_mode) if st.st_ino in (lock.stat().st_ino, gate.stat().st_ino) else st
    monkeypatch.setattr(update.os, "fstat", stat)
    mkdtemp = update.tempfile.mkdtemp
    monkeypatch.setattr(update.tempfile, "mkdtemp", lambda **kw: mkdtemp(dir=tmp_path))
    active = {"meercata-ids-network-recovery.timer", "meercata-alert-delivery.timer"}
    state = {"installed": CURRENT, "fail": "", "calls": [], "active": active}
    monkeypatch.setattr(update, "installed", lambda: state["installed"])

    def unit(name):
        running = name in active
        return {"ActiveState": "active" if running else "inactive", "Job": "",
                "UnitFileState": "disabled" if name in update.IDS_UNITS else "enabled",
                "LoadState": "loaded", "SubState": "running" if running else "dead",
                "MainPID": "4141" if running else "0", "ControlPID": "0", "Type": "notify",
                "ExecStart": "/usr/bin/suricata --af-packet", "InvocationID": "old" if running else ""}
    monkeypatch.setattr(update, "_unit", unit)

    def run(*args, **kwargs):
        state["calls"].append(args)
        if args[1] == "stop":
            active.remove(args[2])
            if state["fail"] == "stop":
                raise update.UpdateError("stop error")
        if args[1] == "start":
            if state["fail"] == "restart" and args[2] in update.IDS_UNITS:
                raise update.UpdateError("start error")
            active.add(args[2])
        if "--install" in args:
            assert not active
            if state["fail"] == "dpkg":
                raise update.UpdateError("install error")
            state["installed"] = NEXT
    monkeypatch.setattr(update, "_run", run)
    return state


@pytest.mark.parametrize("failure", ["", "stop", "dpkg"])
def test_locked_install_preserves_previous_timers(machine, failure):
    active = machine["active"].copy()
    machine["fail"] = failure
    if failure:
        with pytest.raises(update.UpdateError, match="Timers paused" if failure == "dpkg" else "stop error"):
            update._install(Path("dummy"), CURRENT, NEXT)
    else:
        update._install(Path("dummy"), CURRENT, NEXT)
        assert machine["installed"] == NEXT
    assert machine["active"] == (set() if failure == "dpkg" else active)
    assert not any("suricata.service" in args or "secops-portal.service" in args for args in machine["calls"])


class Quiet(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass


@pytest.mark.skipif(not all(shutil.which(tool) for tool in (
    "gpg", "gpgconf", "sqv", "apt-get", "apt-ftparchive", "dpkg-deb", "openssl")),
    reason="Debian repository tools required")
def test_signed_https_repository(tmp_path, monkeypatch):
    if update.os.geteuid() == 0:
        pytest.skip("Run the isolated HTTPS test unprivileged")
    base = tmp_path
    home = base / "signer"
    home.mkdir(mode=0o700)
    repo = base / "served"
    deb = base / "pkg"
    (deb / "DEBIAN").mkdir(parents=True)
    control = ("Package: meercata\nArchitecture: all\nVersion: " + NEXT
               + "\nMaintainer: Test <test@example.test>\nDescription: fixture\n")
    (deb / "DEBIAN/control").write_text(control)
    artifact = base / "test.deb"
    publisher.run("/usr/bin/dpkg-deb", "--build", str(deb), str(artifact))
    status = base / "status"
    status.write_text("Status: install ok installed\n" + control.replace(NEXT, CURRENT) + "\n")
    cert = base / "server.crt"
    key = base / "server.key"
    publisher.run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                  "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                  "-keyout", str(key), "-out", str(cert))
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(repo)))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(update, "CHANNEL", f"https://127.0.0.1:{server.server_port}/")
    monkeypatch.setattr(update, "KEY", base / "archive.gpg")
    monkeypatch.setattr(update, "_trust_anchor", lambda: None)
    original = update._apt_config

    def config(work):
        path = original(work)
        with path.open("a") as stream:
            stream.write(f'Acquire::https::CaInfo "{cert}";\nDir::State::status "{status}";\n')
        return path

    monkeypatch.setattr(update, "_apt_config", config)

    def work(name):
        dest = base / name
        dest.mkdir()
        return dest

    try:
        secret = b"disposable test key\n"
        fp, public = publisher.signing_key(home, secret, create=True)
        assert publisher.signing_key(home, secret, create=False) == (fp, public)
        update.KEY.write_bytes(public)
        data = artifact.read_bytes()
        stage = work("stage")
        publisher.stage(stage, data, NEXT, home, fp, public, secret)
        publisher.publish(stage, repo)
        assert not (repo / "archive.gpg").exists()
        assert not (repo / "private-keys-v1.d").exists()
        current = work("trusted")
        row = update.check(current)
        assert row["Version"] == NEXT
        assert update._download(current, row).read_bytes() == data
        other = Path("/usr/share/keyrings/debian-archive-keyring.gpg")
        update.KEY.write_bytes(other.read_bytes() if other.exists() else b"wrong key")
        with pytest.raises(update.UpdateError):
            update.check(work("wrong"))
        update.KEY.write_bytes(public)
        signed = repo / publisher.SUITE / "InRelease"
        good = signed.read_bytes()
        signed.write_bytes(good.replace(b"Origin: Meercata", b"Origin: Other"))
        with pytest.raises(update.UpdateError):
            update.check(work("tampered"))
        signed.write_bytes(good)
        path = repo / row["Filename"]
        path.write_bytes(b"x" * len(data))
        damaged = work("damaged")
        with pytest.raises(update.UpdateError):
            update._download(damaged, update.check(damaged))
        path.write_bytes(data)
        expired = work("expired")
        publisher.stage(expired, data, NEXT, home, fp, public, secret,
                        now=datetime.now(timezone.utc) - timedelta(days=32))
        publisher.publish(expired, repo)
        with pytest.raises(update.UpdateError):
            update.check(work("stale"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        subprocess.run(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "gpg-agent"])
        shutil.rmtree(home)
        key.unlink()


@pytest.mark.parametrize("uid,keys,install,expected", [
    (1000, "\n0\n", False, "To install, run sudo"),
    (0, "\n\n0\n", False, "Cancelled."),
    (0, "n\n\n0\n", False, "Cancelled."),
    (0, "y\n", True, "Opening the new Meercata menu"),
])
def test_update_menu_reuses_confirmation_and_exits_old_session(proposal, monkeypatch, uid, keys, install, expected):
    calls, _ = proposal
    monkeypatch.setenv("TERM", "dumb")
    reopened = []
    monkeypatch.setattr(update.os, "execve", lambda *args: reopened.append(args))
    monkeypatch.setattr(update.os, "geteuid", lambda: uid)
    out, err = Terminal(), Terminal()
    assert cli.main(["menu"], stdin=Terminal("9\n" + keys), stdout=out, stderr=err) == 0
    text = out.getvalue()
    assert not err.getvalue()
    assert "9) Update Meercata" in text and text.count("$ meercata --update") == 1
    assert expected in text and f"{CURRENT} → {NEXT}" in text
    assert text.count("Install this update") == (1 if uid == 0 else 0)
    assert calls == (["download", "install"] if install else [])
    assert text.count("-- Main menu --") == (1 if install else 2)
    assert "Input closed" not in text
    assert len(reopened) == int(install)
    if install:
        cmd, args, env = reopened[0]
        assert cmd == "/usr/bin/python3" and args == [cmd, "-I", "/usr/bin/meercata", "menu"]
        assert env == {**update.ENV, "TERM": "dumb"} or env.get("NO_COLOR") is not None
        assert "Packets during the interruption" in text


def test_update_menu_no_action_on_open_or_when_current(proposal, monkeypatch):
    calls, row = proposal
    checked = []
    monkeypatch.setattr(update, "check", lambda work: checked.append(work) or row)
    row["Version"] = CURRENT
    for script in ("0\n", "9\n\n0\n"):
        out = Terminal()
        assert cli.main([], stdin=Terminal(script), stdout=out, stderr=Terminal()) == 0
        assert len(checked) == int(script.startswith("9"))
        assert ("up to date" in out.getvalue()) == bool(checked)
    assert not calls


@pytest.mark.parametrize("problem", [update.UpdateError("Repository unavailable"), KeyboardInterrupt()])
def test_update_failure_and_interrupt_return_to_menu(proposal, monkeypatch, problem):
    calls, _ = proposal

    def fail(work):
        raise problem

    monkeypatch.setattr(update, "check", fail)
    out, err = Terminal(), Terminal()
    assert cli.main(["menu"], stdin=Terminal("9\n\n0\n"), stdout=out, stderr=err) == 0
    assert out.getvalue().count("-- Main menu --") == 2
    assert "Watch stopped" not in out.getvalue() and not calls
    if isinstance(problem, KeyboardInterrupt):
        assert "Update interrupted." in out.getvalue()
    else:
        assert "Repository unavailable" in err.getvalue()


def test_update_from_isolated_menu_cannot_modify_host(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "installed", lambda: pytest.fail("unexpected host check"))
    err = Terminal()
    assert cli.main(["menu"], paths=cli.MeercataPaths.isolated(tmp_path),
                    stdin=Terminal("9\n\n0\n"), stdout=Terminal(), stderr=err) == 0
    assert "updates require the installed system" in err.getvalue()


@pytest.mark.parametrize("sensor", update.IDS_UNITS)
def test_update_drains_workers_stops_sensor_and_restores_capture_first(machine, sensor, tmp_path, monkeypatch):
    update.HEALTH_CONFIG.write_text(f'[health]\nmode="ids"\nservice_unit="{sensor}"\n')
    active = machine["active"]
    active.add(sensor)
    before = active.copy()
    active.add("meercata-monitor.service")
    def finish_worker(seconds):
        assert active == {sensor, "meercata-monitor.service"}
        active.remove("meercata-monitor.service")
    monkeypatch.setattr(update.time, "sleep", finish_worker)
    update._install(Path("dummy"), CURRENT, NEXT)
    calls = [(args[1], args[2]) for args in machine["calls"] if args[0] == update.SYSTEMCTL]
    assert calls[2:4] == [("stop", sensor), ("start", sensor)]
    assert set(calls[:2]) == {("stop", name) for name in before - {sensor}}
    assert set(calls[4:]) == {("start", name) for name in before - {sensor}}
    assert active == before
    assert next(tmp_path.glob("*/active-sensor")).read_text() == sensor + "\n"


@pytest.mark.parametrize("failure", ["dpkg", "restart"])
def test_install_failure_restores_vendor_capture_and_restart_failure_holds_timers(machine, failure):
    machine["active"].add("suricata.service")
    machine["fail"] = failure
    with pytest.raises(update.ReviewRequired, match="Timers paused"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert machine["active"] == ({"suricata.service"} if failure == "dpkg" else set())
    assert machine["installed"] == (CURRENT if failure == "dpkg" else NEXT)


@pytest.mark.parametrize("unit", update.IPS_UNITS)
def test_active_ips_refused_before_stopping_anything(machine, unit):
    machine["active"].add(unit)
    with pytest.raises(update.UpdateError, match="Inline protection"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert len(machine["calls"]) == 1


def test_non_passive_config_refused(machine):
    update.HEALTH_CONFIG.write_text('[health]\nmode="ips"\n')
    with pytest.raises(update.UpdateError, match="passive IDS"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert len(machine["calls"]) == 1


@pytest.mark.parametrize("field,value", [("Job", "845"), ("ControlPID", "1"), ("MainPID", "321")])
def test_busy_worker_aborts_before_capture_stop(machine, field, value, monkeypatch):
    machine["active"].add("suricata.service")
    original = update._unit
    def busy(name):
        state = original(name)
        if name == "meercata-alert-delivery.service":
            state[field] = value
        return state
    before = machine["active"].copy()
    monkeypatch.setattr(update, "_unit", busy)
    times = iter([0, 100])
    monkeypatch.setattr(update.time, "monotonic", lambda: next(times))
    with pytest.raises(update.UpdateError, match="still busy"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert machine["active"] == before
    assert all("suricata.service" not in args and "--install" not in args for args in machine["calls"])


def test_stop_fails_before_install_restores_original_state(machine, monkeypatch):
    active = machine["active"]
    active.add("suricata.service")
    before = active.copy()
    run = update._run
    def fail(*args, **kwargs):
        run(*args, **kwargs)
        if args[1:] == ("stop", "suricata.service"):
            raise update.UpdateError("sensor stop failed")
    monkeypatch.setattr(update, "_run", fail)
    with pytest.raises(update.UpdateError, match="sensor stop failed"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert active == before and machine["installed"] == CURRENT


def test_update_never_reuses_old_menu_after_partial_install(proposal, monkeypatch):
    def fail(*args):
        raise update.ReviewRequired("Check recovery")
    monkeypatch.setattr(update, "_install", fail)
    monkeypatch.setattr(update, "reopen_menu", lambda: pytest.fail("unexpected re-entry"))
    out, err = Terminal(), Terminal()
    with pytest.raises(SystemExit) as result:
        cli.main(["menu"], stdin=Terminal("9\ny\n"), stdout=out, stderr=err)
    assert result.value.code == 3 and "Check recovery" in err.getvalue()
    assert out.getvalue().count("-- Main menu --") == 1


def test_failed_relaunch_does_not_reuse_old_menu(proposal, monkeypatch):
    def fail(*args):
        raise OSError("exec failed")
    monkeypatch.setattr(update.os, "execve", fail)
    out = Terminal()
    assert cli.main(["menu"], stdin=Terminal("9\ny\n"), stdout=out, stderr=Terminal()) == 3
    assert "Cannot reopen" in out.getvalue() and out.getvalue().count("-- Main menu --") == 1


def test_old_menu_blocks_bootstrap_before_stopping_sensor(machine, monkeypatch):
    machine["active"].add("suricata.service")
    before = machine["active"].copy()
    monkeypatch.setattr(update_sessions, "_legacy_clients", lambda: ["1234"])
    with pytest.raises(update.UpdateError, match="PID 1234"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert machine["active"] == before
    assert all("suricata.service" not in args and "--install" not in args for args in machine["calls"])


def test_still_running_sensor_blocks_package_installation(machine, monkeypatch):
    machine["active"].add("suricata.service")
    before = machine["active"].copy()
    run = update._run
    def no_stop(*args, **kwargs):
        if args[1:] != ("stop", "suricata.service"):
            return run(*args, **kwargs)
    monkeypatch.setattr(update, "_run", no_stop)
    with pytest.raises(update.UpdateError, match="Capture is still running"):
        update._install(Path("dummy"), CURRENT, NEXT)
    assert machine["active"] == before and machine["installed"] == CURRENT


def test_unverified_download_never_interrupts_service(proposal, monkeypatch):
    def damaged(*args):
        raise update.UpdateError("Damaged download")
    monkeypatch.setattr(update, "_download", damaged)
    monkeypatch.setattr(update, "reopen_menu", lambda: pytest.fail("unexpected re-entry"))
    out, err = Terminal(), Terminal()
    assert cli.main(["menu"], stdin=Terminal("9\ny\n\n0\n"), stdout=out, stderr=err) == 0
    assert "Damaged download" in err.getvalue() and not proposal[0]
    assert out.getvalue().count("-- Main menu --") == 2
