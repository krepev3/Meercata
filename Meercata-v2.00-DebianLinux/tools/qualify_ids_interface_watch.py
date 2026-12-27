"""Test route observation in a disposable network namespace with two veth endpoints."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
IP = "/usr/sbin/ip"


def _exercise() -> dict:
    """Only run inside a fresh, isolated child with no host links."""
    if os.stat("/proc/self/ns/net").st_ino == os.stat(f"/proc/{os.getppid()}/ns/net").st_ino:
        raise RuntimeError("private network namespace required")

    def ip(*argv):
        return subprocess.check_output([IP, *argv], text=True, timeout=5)

    if [link["ifname"] for link in json.loads(ip("-j", "link"))] != ["lo"]:
        raise RuntimeError("test requires an empty network namespace")

    from meercata.interface_watch import InterfaceWatch
    from meercata.paths import MeercataPaths

    ip("link", "add", "labusb0", "type", "veth", "peer", "name", "labwifi0")
    with tempfile.TemporaryDirectory(prefix="meercata-routes-") as tmp:
        paths = MeercataPaths.isolated(Path(tmp))
        paths.config_dir.mkdir(parents=True)
        settings = b'schema_version=1\n[health]\nmode="ids"\ninterface="labusb0"\n'
        paths.controller_config_file.write_bytes(settings)
        root = Path(tmp) / "links"
        for number, name in enumerate(("labusb0", "labwifi0"), start=1):
            ip("link", "set", "dev", name, "up")
            ip("-4", "address", "add", f"192.0.2.{number}/32", "dev", name)
            ip("-6", "address", "add", f"2001:db8::{number}/128", "dev", name, "nodad")
            # Model physical device attributes only. Route selection and link
            # indices below come from the isolated Linux network stack.
            link = root / name
            (link / ("device" if number == 1 else "wireless")).mkdir(parents=True)
            index = json.loads(ip("-j", "link", "show", "dev", name))[0]["ifindex"]
            for key, value in {"type": 1, "ifindex": index, "carrier": 1,
                               "operstate": "up", "carrier_changes": 1}.items():
                (link / key).write_text(str(value))
        watch = InterfaceWatch(paths, root=root)
        checks = []

        def check(expected, interface):
            row = watch.sample()
            if (row["status"], row["detected_interface"], row["observation_only"]) != (expected, interface, True):
                raise RuntimeError(f"unexpected route observation: {row!r}")
            checks.append({"status": expected, "interface": interface})

        check("no-connection", None)
        for family in ("-4", "-6"):
            ip(family, "route", "add", "default", "dev", "labusb0")
        check("matched", "labusb0")
        ip("-4", "route", "replace", "default", "dev", "labwifi0")
        check("ambiguous", None)
        ip("-6", "route", "replace", "default", "dev", "labwifi0")
        check("settling", "labwifi0")
        for status in ("settling", "settling", "stable-mismatch"):
            time.sleep(watch.interval)
            check(status, "labwifi0")
        for family in ("-4", "-6"):
            ip(family, "route", "del", "default", "dev", "labwifi0")
        check("no-connection", None)
        ip("-4", "route", "add", "default", "dev", "labusb0")
        check("matched", "labusb0")
        if (paths.controller_config_file.read_bytes() != settings
                or any(p.exists() for p in (paths.state_dir, paths.run_dir, paths.log_dir))):
            raise RuntimeError("observation changed controller files")
        return {"schema_version": 1, "status": "interface-watch-namespace-passed",
                "checks": checks, "controller_files_unchanged": True,
                "limitations": ["Device kind and carrier attributes are simulated.",
                                "No running sensor or alert delivery switch was exercised."]}


def main() -> int:
    # No outer process code modifies routes. The child refuses a shared namespace.
    child = ("import sys\nsys.path.insert(0, sys.argv[1])\n"
             "from tools.qualify_ids_interface_watch import _exercise\n"
             "import json\nprint(json.dumps(_exercise(), sort_keys=True))")
    return subprocess.run(["/usr/bin/unshare", "--user", "--map-root-user", "--net", "--",
                           sys.executable, "-I", "-B", "-c", child, str(ROOT)], timeout=65).returncode


if __name__ == "__main__":
    raise SystemExit(main())
