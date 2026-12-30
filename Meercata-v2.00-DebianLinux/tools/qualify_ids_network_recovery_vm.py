"""Installed recovery gate for a marked disposable Debian 13 KVM guest only."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import stat
import subprocess
import tempfile
import time

CONFIRMATION = "QUALIFY DISPOSABLE MEERCATA IDS NETWORK RECOVERY VM"
MARKER = Path("/root/meercata-network-recovery-disposable")
INTERFACE, PEER = "mrcap0", "mrpeer0"
GUARD = "meercata-ids-network-recovery"
STATE = Path("/var/lib/meercata/privileged/network-recovery/state.json")
SID = 9900029


def run(argv, timeout=30):
    value = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if value.returncode:
        raise RuntimeError(f"{argv[0]} failed: {value.stderr[-1800:] or value.stdout[-1800:]}")
    return value.stdout


def require_guest(confirmation):
    if confirmation != CONFIRMATION or os.geteuid() != 0:
        raise RuntimeError("explicit disposable-guest confirmation and root required")
    release = platform.freedesktop_os_release()
    if release.get("ID") != "debian" or release.get("VERSION_ID") != "13":
        raise RuntimeError("this qualifier is restricted to Debian 13")
    metadata = MARKER.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
            or metadata.st_mode & 0o077 or MARKER.read_text() != "MEERCATA DISPOSABLE NETWORK RECOVERY VM"):
        raise RuntimeError("disposable root-owned guest marker is unavailable")
    if run(["/usr/bin/systemd-detect-virt", "--vm"]).strip() not in {"kvm", "qemu"}:
        raise RuntimeError("a disposable QEMU/KVM guest is required")


def unit(name):
    return dict(row.split("=", 1) for row in run([
        "/usr/bin/systemctl", "show", name, "--no-pager",
        "--property=ActiveState,SubState,MainPID,InvocationID,UnitFileState,Result",
    ]).splitlines() if "=" in row)


def wait_for(predicate, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    raise RuntimeError("installed recovery qualification deadline expired")


def load_state():
    try:
        return json.loads(STATE.read_text())
    except FileNotFoundError:
        return None


SERVER = """
import http.server,socket,threading
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'ok')
 def log_message(self,*args):pass
server=http.server.HTTPServer(('198.18.29.2',8080),Handler)
threading.Thread(target=server.serve_forever,daemon=True).start()
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind(('198.18.29.2',9000))
while True:sock.recvfrom(65535)
"""

PRESSURE = """
import socket,time
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
deadline=time.monotonic()+90;payload=b'Meercata disposable recovery pressure'*16
while time.monotonic()<deadline:
 started=time.monotonic()
 for _ in range(100):sock.sendto(payload,('198.18.29.2',9000))
 time.sleep(max(0,.01-(time.monotonic()-started)))
"""


def qualify(confirmation):
    require_guest(confirmation)
    sys_path = "/usr/lib/meercata/python"
    import sys
    sys.dont_write_bytecode = True
    sys.path.insert(0, sys_path)
    from meercata import __version__
    from meercata.debian_lifecycle import _load_installed_manifest, _verify_installed_payload
    if __version__ != "2.0.0.dev29":
        raise RuntimeError("the dev29 candidate must be installed")
    payload = _verify_installed_payload(_load_installed_manifest(), require_root_owner=True)
    if STATE.exists() or unit(GUARD + ".timer")["ActiveState"] != "inactive":
        raise RuntimeError("a fresh guest with an inactive guard is required")
    if unit("suricata.service")["ActiveState"] != "inactive":
        raise RuntimeError("the disposable guest sensor must start stopped")
    if unit(GUARD + ".timer")["UnitFileState"] != "disabled":
        raise RuntimeError("package installation unexpectedly enabled recovery")
    workspace = Path(tempfile.mkdtemp(prefix="meercata-recovery-qualification-", dir="/var/tmp"))
    controller = Path("/etc/meercata/meercata.toml")
    yaml_path = Path("/etc/suricata/suricata.yaml")
    policy = Path("/etc/meercata/ids-network-recovery.toml")
    rules = Path("/var/lib/suricata/rules/suricata.rules")
    files = (controller, yaml_path, policy, rules)
    original = {}
    for path in files:
        if path.exists():
            meta = path.stat()
            original[path] = (path.read_bytes(), stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid)
        else:
            original[path] = None
    namespace = "mrg-" + secrets.token_hex(4)
    children = []
    quota = Path("/sys/fs/cgroup/system.slice/suricata.service/cpu.max")
    installed_files = {}
    report = {"schema_version": 1, "status": "failed",
              "started_utc": datetime.now(timezone.utc).isoformat(),
              "project_version": __version__, "output_directory": str(workspace),
              "verified_payload": payload, "checks": [], "fault_injection": "private guest sensor CPU cgroup pressure"}

    def check(name, details):
        report["checks"].append({"check_id": name, "status": "passed", "details": details})
        print("Passed: " + name, flush=True)

    def write(path, contents, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        path.chmod(mode)
        installed_files[path] = hashlib.sha256(path.read_bytes()).hexdigest()

    def health():
        result = subprocess.run(["/usr/bin/meercata", "health", "--json"],
                                capture_output=True, text=True, timeout=15)
        return json.loads(result.stdout)

    def canary():
        eve = Path("/var/log/suricata/eve.json")
        with eve.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            port = int(run([
                "/usr/bin/curl", "--silent", "--show-error", "--ipv4", "--noproxy", "*",
                "--interface", INTERFACE, "--max-time", "5",
                "-A", "Meercata-recovery-test/" + secrets.token_hex(8),
                "-o", "/dev/null", "-w", "%{local_port}", "http://198.18.29.2:8080/",
            ], timeout=8))
            def found():
                while True:
                    offset = stream.tell()
                    line = stream.readline()
                    if not line or not line.endswith(b"\n"):
                        stream.seek(offset)
                        return None
                    row = json.loads(line)
                    if (row.get("event_type") == "alert" and row.get("src_port") == port
                            and row.get("alert", {}).get("signature_id") == SID):
                        return hashlib.sha256(line).hexdigest()
            return wait_for(found, 20)

    try:
        check("package.disabled-by-default", {"timer": unit(GUARD + ".timer")})
        run(["/usr/sbin/ip", "netns", "add", namespace])
        run(["/usr/sbin/ip", "link", "add", INTERFACE, "type", "veth", "peer", "name", PEER])
        run(["/usr/sbin/ip", "link", "set", PEER, "netns", namespace])
        run(["/usr/sbin/ip", "addr", "add", "198.18.29.1/30", "dev", INTERFACE])
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "up"])
        for args in (["addr", "add", "198.18.29.2/30", "dev", PEER],
                     ["link", "set", PEER, "up"], ["link", "set", "lo", "up"]):
            run(["/usr/sbin/ip", "netns", "exec", namespace, "/usr/sbin/ip", *args])
        server_log = (workspace / "server.log").open("wb")
        children.append(subprocess.Popen([
            "/usr/sbin/ip", "netns", "exec", namespace, "/usr/bin/python3", "-c", SERVER,
        ], stdout=server_log, stderr=server_log))
        # Keep capture advancing during the zero-drop post-restart checks.
        # This traffic is confined to the disposable guest's private veth.
        children.append(subprocess.Popen([
            "/usr/bin/python3", "-c",
            "import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "for _ in range(360):\n s.sendto(b'Meercata bounded heartbeat',('198.18.29.2',9000));time.sleep(1)\n",
        ], stdout=server_log, stderr=server_log))
        write(controller, f'schema_version=1\n[health]\nmode="ids"\ninterface="{INTERFACE}"\n', 0o644)
        write(rules, 'alert http any any -> any any (msg:"Meercata installed recovery canary"; '
              'flow:established,to_server; http.user_agent; content:"Meercata-recovery-test"; '
              f'priority:1; sid:{SID}; rev:1;)\n', 0o644)
        write(yaml_path,
              "%YAML 1.1\n---\nrunmode: workers\n"
              "default-log-dir: /var/log/suricata\n"
              "default-rule-path: /var/lib/suricata/rules\nrule-files: [suricata.rules]\n"
              "stats:\n  enabled: yes\n  interval: 1\nstream:\n  checksum-validation: no\n"
              f"af-packet:\n  - interface: {INTERFACE}\n"
              "    threads: 1\n    cluster-id: 29\n    cluster-type: cluster_flow\n"
              "    use-mmap: yes\n    tpacket-v3: yes\n    ring-size: 64\n"
              "outputs:\n  - eve-log:\n      enabled: yes\n      filetype: regular\n"
              "      filename: eve.json\n      types:\n        - alert\n        - stats:\n"
              "            totals: yes\n            threads: no\n"
              "unix-command:\n  enabled: yes\n  filename: /run/suricata/suricata-command.socket\n"
              "logging:\n  default-log-level: info\n  outputs:\n"
              "    - file:\n        enabled: yes\n        filename: /var/log/suricata/suricata.log\n")
        run(["/usr/bin/systemctl", "start", "suricata.service"], timeout=100)
        wait_for(lambda: health()["status"] == "healthy")
        check("capture.initial", {"runtime": unit("suricata.service"), "canary": canary()})
        write(policy, "schema_version=1\nenabled=true\n")
        run(["/usr/bin/systemctl", "enable", "--now", GUARD + ".timer"])
        wait_for(lambda: (load_state() or {}).get("context"))
        before = unit("suricata.service")
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "down"])
        time.sleep(2)
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "up"])
        # No unit/drop-in or package file is changed by this pressure injection.
        if not quota.exists():
            for parent in (Path("/sys/fs/cgroup"), Path("/sys/fs/cgroup/system.slice")):
                control = parent / "cgroup.subtree_control"
                if "cpu" not in control.read_text().split():
                    control.write_text("+cpu")
        quota.write_text("1000 100000")
        pressure_log = (workspace / "pressure.log").open("wb")
        pressure = subprocess.Popen(["/usr/bin/python3", "-c", PRESSURE],
                                    stdout=pressure_log, stderr=pressure_log)
        children.append(pressure)
        pending = wait_for(lambda: (load_state() or {}).get("pending"), 85)
        quota.write_text("max 100000")
        pressure.terminate()
        pressure.wait(timeout=5)
        receipt_file = STATE.parent / (pending + ".json")
        def verified():
            receipt = json.loads(receipt_file.read_text())
            if receipt["phase"] == "operator-review-required":
                raise RuntimeError("installed recovery failed: " + receipt.get("error", ""))
            return receipt if receipt["phase"] == "verified" else None
        # Allow the full systemd guard timeout, including TCP gap verification.
        receipt = wait_for(verified, 420)
        after = unit("suricata.service")
        if before["InvocationID"] == after["InvocationID"]:
            raise RuntimeError("the installed guard did not restart its sensor")
        if (load_state() or {}).get("pending") is not None:
            wait_for(lambda: (load_state() or {}).get("pending") is None, 10)
        check("recovery.installed-systemd-sandbox", {
            "before": before, "after": after, "receipt": receipt,
            "guard_result": unit(GUARD + ".service"), "real_kernel_loss_evidence": True})
        wait_for(lambda: health()["status"] == "healthy")
        check("capture.recovered", {"health": health(), "canary": canary()})
        time.sleep(12)
        if unit("suricata.service")["InvocationID"] != after["InvocationID"]:
            raise RuntimeError("the sensor restarted repeatedly after recovery")
        check("recovery.no-loop", {"attempts": len(load_state()["attempts"])})
        run(["/usr/bin/systemctl", "stop", "suricata.service"])
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "down"])
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "up"])
        time.sleep(12)
        if unit("suricata.service")["ActiveState"] != "inactive":
            raise RuntimeError("the guard started an intentionally stopped sensor")
        check("recovery.respects-stopped-sensor", {"runtime": unit("suricata.service")})
        report["status"] = "ids-network-recovery-installed-vm-qualified"
    except BaseException as exc:
        report["error"] = f"{type(exc).__name__}: {str(exc)[:2000]}"
    finally:
        try:
            if quota.exists():
                quota.write_text("max 100000")
            run(["/usr/bin/systemctl", "disable", "--now", GUARD + ".timer"])
            run(["/usr/bin/systemctl", "stop", GUARD + ".service"], timeout=25)
            run(["/usr/bin/systemctl", "stop", "suricata.service"], timeout=75)
            for child in children:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
            run(["/usr/sbin/ip", "link", "delete", INTERFACE])
            run(["/usr/sbin/ip", "netns", "delete", namespace])
            for path, expected in installed_files.items():
                if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                    raise RuntimeError(f"guest fixture file changed unexpectedly: {path}")
                previous = original[path]
                if previous is None:
                    path.unlink()
                else:
                    path.write_bytes(previous[0])
                    os.chown(path, previous[2], previous[3])
                    path.chmod(previous[1])
            report["cleanup"] = {"guard_disabled": unit(GUARD + ".timer")["UnitFileState"] == "disabled",
                                 "guard_inactive": unit(GUARD + ".service")["ActiveState"] == "inactive",
                                 "sensor_inactive": unit("suricata.service")["ActiveState"] == "inactive",
                                 "guest_configuration_restored": True}
            if not all(report["cleanup"].values()):
                raise RuntimeError("guest cleanup is incomplete")
        except Exception as exc:
            report.update(status="cleanup-required", cleanup_error=f"{type(exc).__name__}: {str(exc)[:2000]}")
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        report["qualifier_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        report["limitations"] = [
            "Disposable Debian 13 KVM guest and private veth; no physical Wi-Fi disruption.",
            "CPU cgroup pressure induces actual kernel loss; the original engine/driver defect is not reproduced.",
            "The production root adapter, package integrity checks and installed systemd sandbox are exercised.",
            "Hardware Wi-Fi pilot and representative deployment capacity remain separate gates.",
        ]
        (workspace / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirmation", required=True)
    args = parser.parse_args()
    report = qualify(args.confirmation)
    print(json.dumps(report, indent=2, sort_keys=True))
    if report["status"] != "ids-network-recovery-installed-vm-qualified":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
