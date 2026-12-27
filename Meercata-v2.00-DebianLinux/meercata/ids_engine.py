"""Fixed AF_PACKET engine and trust checks for the managed IDS service."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path
from typing import Sequence, TextIO

from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError, MeercataError
from meercata.health_config import load_health_config
from meercata.ips_engine import _notify_socket
from meercata.paths import MeercataPaths

IDS_UNIT = "meercata-suricata-ids.service"
IDS_LAUNCHER = "/usr/lib/meercata/bin/meercata-ids-engine"


def check_log_paths(path: Path, *, production: bool, leaf: str = "eve.json", missing_dir_ok: bool = False) -> None:
    """Prevent a root sensor from opening untrusted EVE/PID output paths."""
    directory = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in path.absolute().parts[1:]:
            try:
                child = os.open(component, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            except FileNotFoundError:
                if missing_dir_ok:
                    return
                raise
            os.close(directory)
            directory = child
            metadata = os.fstat(directory)
            if production and (metadata.st_uid != 0 or metadata.st_mode & 0o022):
                raise IdsOperationError("IDS output directories must be root-owned and not group/world writable")
        try:
            descriptor = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            return
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise IdsOperationError("IDS EVE/PID output must be a regular file without links")
            if production and (metadata.st_uid != 0 or metadata.st_mode & 0o022):
                raise IdsOperationError("IDS EVE/PID output must be root-owned and not group/world writable")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise IdsOperationError("IDS output directory is missing, unsafe, or symlinked") from exc
    finally:
        os.close(directory)


def trusted_hash(path: Path, *, production: bool, missing_ok: bool = False,
                 allow_root_sticky_parents: bool = False) -> str | None:
    """Read a bounded fixed file without following symlinks in any component."""
    directory = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    descriptor = None
    try:
        for component in path.absolute().parts[1:-1]:
            child = os.open(component, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
            metadata = os.fstat(directory)
            # Private state may live below the package's root-owned sticky
            # operator directory. Sticky semantics protect its root-owned
            # child; every following component still requires root ownership.
            writable_parent = metadata.st_mode & 0o022
            protected_sticky = allow_root_sticky_parents and metadata.st_mode & stat.S_ISVTX
            if production and (metadata.st_uid != 0 or (writable_parent and not protected_sticky)):
                raise IdsOperationError("IDS configuration/code parent is not root-controlled")
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 128 * 1024 * 1024:
            raise IdsOperationError("IDS configuration/code file is not a bounded regular file")
        if production and (metadata.st_uid != 0 or metadata.st_mode & 0o022):
            raise IdsOperationError("IDS configuration/code file is not root-controlled")
        digest, total = hashlib.sha256(), 0
        while chunk := os.read(descriptor, 65536):
            total += len(chunk)
            if total > 128 * 1024 * 1024:
                raise IdsOperationError("IDS configuration/code file is oversized")
            digest.update(chunk)
        return digest.hexdigest()
    except FileNotFoundError:
        if missing_ok:
            return None
        raise IdsOperationError("required IDS configuration/code file is missing") from None
    except OSError as exc:
        raise IdsOperationError("cannot safely read fixed IDS configuration/code file") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


class IdsEngineLauncher:
    def __init__(self, paths: MeercataPaths, *, runner_factory=CommandRunner, execve=os.execve):
        self.paths, self.runner_factory, self.execve = paths, runner_factory, execve

    def command(self) -> tuple[str, ...]:
        production = self.paths == MeercataPaths.production()
        if production and os.geteuid() != 0:
            raise IdsOperationError("IDS engine requires effective root")
        if production:
            release = platform.freedesktop_os_release()
            if release.get("ID") != "debian" or release.get("VERSION_ID") != "13" or platform.machine() != "x86_64":
                raise IdsOperationError("managed IDS is qualified only for Debian 13 x86-64")
        trusted_hash(self.paths.controller_config_file, production=production)
        config = load_health_config(self.paths)
        if config.mode != "ids" or config.systemd_unit != IDS_UNIT:
            raise IdsOperationError(f"managed IDS requires health.mode='ids' and health.service_unit='{IDS_UNIT}'")
        if (config.eve_path != self.paths.suricata_log_dir / "eve.json"
                or config.socket_path != self.paths.suricata_run_dir / "suricata-command.socket"):
            raise IdsOperationError("managed IDS requires the standard Suricata EVE and socket paths")
        trusted_hash(self.paths.suricata_config_file, production=production)
        trusted_hash(self.paths.suricata_rules_dir / "suricata.rules", production=production)
        check_log_paths(self.paths.suricata_log_dir, production=production)
        check_log_paths(self.paths.suricata_run_dir, production=production, leaf="suricata.pid", missing_dir_ok=True)
        return ("/usr/bin/suricata", "-c", str(self.paths.suricata_config_file),
                "-S", str(self.paths.suricata_rules_dir / "suricata.rules"),
                f"--af-packet={config.interface}", "-l", str(self.paths.suricata_log_dir),
                "--pidfile", str(self.paths.suricata_run_dir / "suricata.pid"), "--init-errors-fatal",
                "--set", "unix-command.enabled=yes", "--set", f"unix-command.filename={config.socket_path}")

    def test(self) -> dict:
        self.command()
        commands = {
            "ids.build-info": CommandDefinition.fixed(("/usr/bin/suricata", "--build-info"), timeout_seconds=15),
            "ids.config-test": CommandDefinition.fixed(("/usr/bin/suricata", "-T", "-c", str(self.paths.suricata_config_file), "-S", str(self.paths.suricata_rules_dir / "suricata.rules"), "--init-errors-fatal"), timeout_seconds=90),
        }
        runner = self.runner_factory(commands)
        build = runner.run("ids.build-info")
        if not build.succeeded or build.stdout_truncated or build.stderr_truncated:
            raise IdsOperationError("Suricata build discovery failed")
        if re.search(r"Suricata version 8\.0\.[0-9]+(?:\s|$)", build.stdout) is None:
            raise IdsOperationError("managed IDS requires the qualified Suricata 8.0.x line")
        for label in ("AF_PACKET support", "Unix socket enabled", "Detection enabled", "Systemd support"):
            if re.search(re.escape(label) + r":\s+yes\b", build.stdout, re.IGNORECASE) is None:
                raise IdsOperationError(f"Suricata lacks required {label}")
        result = runner.run("ids.config-test")
        if not result.succeeded or result.stdout_truncated or result.stderr_truncated:
            raise IdsOperationError("strict Suricata configuration/rule validation failed")
        return {"status": "validated", "capture_mode": "AF_PACKET", "unit": IDS_UNIT}

    def run(self) -> None:
        command = self.command()
        self.execve(command[0], command, {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                                         "PATH": "/usr/sbin:/usr/bin", "NOTIFY_SOCKET": _notify_socket()})
        raise IdsOperationError("IDS engine exec unexpectedly returned")


def main(argv: Sequence[str] | None = None, *, paths: MeercataPaths | None = None,
         stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("test", "run"))
    args = parser.parse_args(argv)
    try:
        engine = IdsEngineLauncher(paths or MeercataPaths.production())
        if args.action == "test":
            print(json.dumps(engine.test(), sort_keys=True), file=stdout or sys.stdout)
        else:
            engine.run()
        return 0
    except MeercataError as exc:
        print(f"meercata-ids-engine: {exc}", file=stderr or sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
