"""No real systemd actions or network access in forwarding control tests."""
from io import StringIO
import json
import subprocess
from types import SimpleNamespace

import pytest

from meercata import forwarding as ctl
from meercata.cli import main
from meercata.errors import MonitorDeliveryError
from meercata.paths import MeercataPaths


class Terminal(StringIO):
    def isatty(self):
        return True


class Units:
    def __init__(self):
        self.timer = dict(LoadState="loaded", ActiveState="active", SubState="waiting",
                          Triggers=ctl.WORKER, UnitFileState="enabled", Job="")
        self.worker = dict(LoadState="loaded", ActiveState="inactive", SubState="dead",
                           User="meercata", Group="meercata", Type="oneshot", Job="",
                           Result="success", InvocationID="old", ExecMainStatus="0")
        self.calls = []
        self.fail = None
        self.sent = False
        self.probes = []
        self.stale = False

    def run(self, argv, **kwargs):
        assert argv[:3] == ["/usr/bin/systemctl","--no-ask-password","--no-pager"]
        action, unit = argv[3:5]
        assert unit in {ctl.TIMER,ctl.WORKER}
        assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["timeout"] <= 90
        target = self.timer if unit == ctl.TIMER else self.worker
        if action == "show":
            return SimpleNamespace(returncode=0, stdout="\n".join(f"{k}={v}" for k,v in target.items()))
        self.calls.append((action,unit))
        if self.fail == (action,unit):
            return SimpleNamespace(returncode=1, stdout="private output")
        if unit == ctl.TIMER:
            target.update(ActiveState="active" if action=="start" else "inactive",
                          SubState="waiting" if action=="start" else "dead")
        else:
            assert action=="start" and self.timer["ActiveState"]=="inactive"
            self.sent=True
            if not self.stale:
                target.update(InvocationID="new", ActiveState="inactive", Result="success", ExecMainStatus="0")
        return SimpleNamespace(returncode=0, stdout="")

    def pause(self):
        self.timer.update(ActiveState="inactive", SubState="dead")


@pytest.fixture
def units(tmp_path, monkeypatch):
    u = Units()
    paths = MeercataPaths.isolated(tmp_path)
    monkeypatch.setattr(MeercataPaths,"production",classmethod(lambda cls:paths))
    monkeypatch.setattr(ctl.os,"geteuid",lambda:0)
    monkeypatch.setattr(ctl.subprocess,"run",u.run)
    config=SimpleNamespace(endpoint="https://example.test"+ctl.pairing.INGEST,
                           token_file=paths.monitor_delivery_token_file)
    monkeypatch.setattr(ctl.pairing,"_configuration",lambda paths:("eth1",config,"unprinted-binding"))
    monkeypatch.setattr(ctl,"_read_token",lambda *a,**kw:"private-key")
    def probe(cfg,key,interface):
        assert key=="private-key" and cfg==config
        u.probes.append(interface)
        return dict(status="active", sensor="edge-01", interface=interface)
    monkeypatch.setattr(ctl.pairing,"probe",probe)
    return u


def command(*args, answer="y\n", terminal=True):
    stream = Terminal if terminal else StringIO
    out,err=stream(),stream()
    code=main(["alert-delivery",*args],stdin=stream(answer),stdout=out,stderr=err)
    text=out.getvalue()+err.getvalue()
    assert not any(key in text for key in ["private-key","unprinted-binding","private output"])
    return code,text


def test_status_read_only_without_root(units,monkeypatch):
    monkeypatch.setattr(ctl.os,"geteuid",lambda:1000)
    code,text=command("forwarding-status","--json")
    assert code==0 and json.loads(text)["status"]=="running"
    for action in ("pause","resume"):
        code,text=command(action,"--yes")
        assert code==3 and "root terminal" in text
    assert not units.calls and not units.probes


@pytest.mark.parametrize("action",["pause","resume"])
@pytest.mark.parametrize("answer",["","\n","n\n","maybe\n"])
def test_confirmation_default_no(units,action,answer):
    if action=="resume":
        units.pause()
    code,text=command(action,answer=answer)
    assert code==0 and "Cancelled" in text and not units.calls
    if action=="resume":
        assert "example.test" in text and "edge-01" in text and "eth1" in text


def test_interactive_menu_and_status(units,monkeypatch):
    monkeypatch.setenv("TERM","dumb")
    out,err=Terminal(),Terminal()
    assert main(["menu"],stdin=Terminal("2\n9\n6\ny\n\n8\n\n7\ny\n\n0\n0\n0\n"),
                stdout=out,stderr=err)==0
    view=out.getvalue()
    assert not err.getvalue()
    for label in ("5) API connection","6) Pause automatic","7) Resume automatic","8) Forwarding status",
                  "PAUSED","RUNNING","edge-01","example.test","Automatic forwarding resumed."):
        assert label in view
    assert units.calls==[("stop",ctl.TIMER), ("start",ctl.WORKER), ("start",ctl.TIMER)]
    assert "private-key" not in view and "unprinted-binding" not in view


def test_noninteractive_requires_explicit_confirmation(units):
    assert command("pause",terminal=False)[0]==3
    assert command("pause","--json")[0]==3
    assert not units.calls
    code,text=command("pause","--json","--yes",terminal=False)
    assert code==0 and json.loads(text)["status"]=="paused"
    assert units.calls==[("stop",ctl.TIMER)]


def test_pause_waits_for_running_worker_without_stopping_it(units,monkeypatch):
    units.worker.update(ActiveState="activating",Job="123")
    def completed(_):
        assert units.timer["ActiveState"]=="inactive"
        units.worker.update(ActiveState="inactive",Job="")
    monkeypatch.setattr(ctl.time,"sleep",completed)
    code,text=command("pause")
    assert code==0 and "paused" in text
    assert units.calls==[("stop",ctl.TIMER)] and not units.probes
    assert units.timer["UnitFileState"]=="enabled"
    assert "already paused" in command("pause")[1]
    assert len(units.calls)==1


def test_worker_timeout_does_not_report_success(units,monkeypatch):
    units.worker.update(ActiveState="activating")
    ticks=iter([5,96])
    monkeypatch.setattr(ctl.time,"monotonic",lambda:next(ticks))
    code,text=command("pause")
    assert code==3 and "may still be sending" in text
    assert units.calls==[("stop",ctl.TIMER)]


def test_resume_verifies_runs_once_and_preserves_disabled_boot(units):
    units.pause()
    units.timer["UnitFileState"]="disabled"
    code,text=command("resume","--yes","--json")
    assert code==0 and json.loads(text)["destination"]["sensor"]=="edge-01"
    assert units.timer["UnitFileState"]=="disabled"
    assert units.calls==[("start",ctl.WORKER),("start",ctl.TIMER)]
    assert units.probes and "already running" in command("resume")[1] and len(units.calls)==2


def test_probe_rejected_keeps_timer_paused(units,monkeypatch):
    units.pause()
    def denied(*args):
        raise MonitorDeliveryError("Credential rejected (HTTP 401).")
    monkeypatch.setattr(ctl.pairing,"probe",denied)
    code,text=command("resume")
    assert code==3 and "401" in text and not units.calls


def test_changed_sensor_between_prompt_and_commit_stays_paused(units,monkeypatch):
    units.pause()
    names=iter(["one","two"])
    monkeypatch.setattr(ctl.pairing,"probe",lambda *a:dict(sensor=next(names)))
    code,text=command("resume")
    assert code==3 and "changed" in text and not units.calls


def test_pending_activation_blocks_resume(units):
    units.pause()
    path=MeercataPaths.production().monitor_delivery_token_dir/ctl.pairing.PENDING
    path.parent.mkdir(parents=True)
    path.touch()
    code,text=command("resume")
    assert code==3 and "pending" in text and not units.calls and not units.probes


@pytest.mark.parametrize("key,value",[("User","root"),("Type","simple"),("Group","root"),("Job","123")])
def test_unexpected_worker_rejected(units,key,value):
    units.pause()
    units.worker[key]=value
    assert command("resume")[0]==3 and not units.calls


def test_worker_failure_never_enables_repeated_delivery(units):
    units.pause()
    units.fail=("start",ctl.WORKER)
    code,text=command("resume")
    assert code==3 and "first delivery run failed" in text
    assert units.calls==[("start",ctl.WORKER)] and units.timer["ActiveState"]=="inactive"


@pytest.fixture
def backlog(units, monkeypatch):
    """Reproduce a successful HTTPS batch with the service exiting 2."""
    units.pause()
    report = {
        "schema_version": 1, "status": "alert-delivery-run", "exit_code": 2,
        "delivery": dict(status="delivery-complete", attempted=60, delivered=60,
                         retried=0, dead_lettered=0),
        "collection": dict(status="collected", exit_code=0, error="private output"),
        "health": dict(status="critical", pending=325, retrying=20, dead_letters=250),
    }
    invocation = "1" * 32

    def run(argv, **kwargs):
        if argv[0] == "/usr/bin/journalctl":
            assert "_SYSTEMD_UNIT=" + ctl.WORKER in argv
            assert "_SYSTEMD_INVOCATION_ID=" + invocation in argv
            assert kwargs["timeout"] <= 3 and kwargs["stdin"] == subprocess.DEVNULL
            return SimpleNamespace(returncode=0, stdout=json.dumps(report).encode())
        result = units.run(argv, **kwargs)
        if argv[3:5] == ["start", ctl.WORKER]:
            units.worker.update(InvocationID=invocation, ActiveState="failed", Result="exit-code",
                                ExecMainStatus=str(report["exit_code"]), ExecMainExitTimestamp="today")
            result.returncode = 1
        return result

    monkeypatch.setattr(ctl.subprocess, "run", run)
    return report


@pytest.mark.parametrize("code,health", [(2,"critical"), (1,"degraded")])
def test_verified_batch_resumes_with_explicit_queue_warning(units, backlog, code, health):
    backlog["exit_code"] = code
    backlog["health"].update(status=health, dead_letters=250 if code == 2 else 0)
    rc, text = command("resume")
    assert rc == 0 and f"Queue health remains {health}" in text
    assert "60/60 delivered" in text and "325 pending" in text
    assert units.calls == [("start",ctl.WORKER), ("start",ctl.TIMER)]
    result = json.loads(command("forwarding-status", "--json")[1])
    assert result["last_run"]["health"] == health
    assert result["last_run"]["dead_letters"] == backlog["health"]["dead_letters"]
    assert result["status"] == "running" and not result["changed"]


def test_only_historical_dead_letters_with_verified_pairing(units, backlog):
    backlog["delivery"].update(attempted=0, delivered=0)
    backlog["health"].update(pending=0, retrying=0)
    rc, text = command("resume", "--yes")
    assert rc == 0 and "Dead letters remain saved" in text
    assert units.probes and units.timer["ActiveState"] == "active"


@pytest.mark.parametrize("failure", ["retry", "rejection", "source", "invalid", "stale",
                                     "no-progress", "malformed", "unknown"])
def test_failed_batch_does_not_resume(units, backlog, failure):
    if failure == "retry":
        backlog["delivery"].update(delivered=59, retried=1)
    elif failure == "rejection":
        backlog["delivery"].update(delivered=59, dead_lettered=1)
    elif failure == "source":
        backlog["collection"].update(exit_code=3, status="source-error")
    elif failure == "invalid":
        backlog["delivery"]["attempted"] = 61
    elif failure == "stale":
        units.worker["InvocationID"] = "1" * 32
    elif failure == "no-progress":
        backlog["delivery"].update(delivered=0, attempted=0)
    elif failure == "malformed":
        backlog["health"]["pending"] = "private output"
    else:
        backlog.update(exit_code=3)
        backlog["health"].update(status="unknown")
    assert command("resume")[0] == 3
    assert units.calls == [("start", ctl.WORKER)] and units.timer["ActiveState"] == "inactive"


def test_status_remains_available_with_no_journal_access(units, monkeypatch):
    units.worker.update(InvocationID="a" * 32, ActiveState="failed")

    def run(argv, **kwargs):
        if argv[0] == "/usr/bin/journalctl":
            raise PermissionError("private output")
        return units.run(argv, **kwargs)

    monkeypatch.setattr(ctl.subprocess, "run", run)
    rc, text = command("forwarding-status")
    assert rc == 0 and "RUNNING" in text and "worker journal" in text
    assert not units.calls


def test_stale_result_never_starts_timer(units):
    units.pause()
    units.stale=True
    code,text=command("resume")
    assert code==3 and "successful delivery" in text
    assert units.calls==[("start",ctl.WORKER)]


def test_unit_not_available_and_timer_failure_are_visible(units):
    units.timer["LoadState"]="not-found"
    assert command("forwarding-status")[0]==3
    units.timer["LoadState"]="loaded"
    units.fail=("stop",ctl.TIMER)
    assert command("pause")[0]==3
    units.pause()
    units.fail=("start",ctl.TIMER)
    assert command("resume")[0]==3 and units.sent and units.timer["ActiveState"]=="inactive"


def test_sandbox_never_reaches_host_systemd(tmp_path,monkeypatch):
    monkeypatch.setattr(subprocess,"run",lambda *a,**kw:pytest.fail("unexpected subprocess"))
    for action in ("forwarding-status","pause","resume"):
        assert main(["alert-delivery",action],paths=MeercataPaths.isolated(tmp_path),
                    stdout=StringIO(),stderr=StringIO())==3


def test_disallow_stopping_worker_and_foreign_units():
    for action,unit in [("stop",ctl.WORKER),("start","suricata.service"),("restart",ctl.TIMER)]:
        with pytest.raises(MonitorDeliveryError):
            ctl._systemctl(action,unit)
