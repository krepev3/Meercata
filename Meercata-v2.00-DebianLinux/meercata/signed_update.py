"""An explicit Meercata-only upgrade from the private signed APT channel.

The bootstrap uses the same client before the first upgrade. No URL, key,
package name, path or command is accepted from the CLI.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import TextIO

CHANNEL = "https://127.0.0.1:8743/"
KEY = Path("/etc/meercata/updates/archive.gpg")
LOCK = Path("/run/meercata/controller.lock")
TIMERS = (
    "meercata-monitor", "meercata-monitor-freshness", "meercata-ids-network-recovery",
    "meercata-alert-delivery", "meercata-monitor-delivery", "meercata-monitor-delivery-health",
    "meercata-health",
)
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+~dev[0-9]+-[1-9][0-9]{0,2}")
MAX_PACKAGE = 128 * 1024 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


class UpdateError(Exception):
    """Safe diagnostics for the terminal."""


def _run(*argv: str, cwd: Path = Path("/"), config: Path | None = None,
         timeout: int = 45) -> str:
    env = ENV.copy()
    if config:
        env["APT_CONFIG"] = str(config)
    # Do not include subprocess output in a report. Only parse bounded stdout.
    with tempfile.TemporaryFile(dir="/var/tmp") as log:
        result = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.DEVNULL, timeout=timeout)
        if result.returncode or log.tell() > 1024 * 1024:
            raise UpdateError(f"{Path(argv[0]).name} failed during the update.")
        log.seek(0)
        return log.read().decode("utf-8").strip()


def installed() -> str:
    value = _run("/usr/bin/dpkg-query", "-W", "-f=${Status} ${Version}", "meercata")
    status, _, version = value.rpartition(" ")
    if status != "install ok installed" or not VERSION.fullmatch(version):
        raise UpdateError("Meercata must be installed, configured and free of package holds.")
    return version


def _trust_anchor() -> None:
    if not KEY.exists():
        raise UpdateError("Private updates are not configured. Install the administrator's signing key first.")
    for path in (KEY, *KEY.parents):
        info = path.lstat()
        check = stat.S_ISREG if path == KEY else stat.S_ISDIR
        if not check(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise UpdateError("Unsafe ownership or permissions on the repository key path.")


def _apt_config(work: Path) -> Path:
    # Completely separate sources, lists, caches, preferences, auth and hooks.
    # APT_CONFIG is read before the machine's apt.conf.d files.
    work.chmod(0o711)
    (work / "empty.d").mkdir()
    for name in ("lists", "archives"):
        (work / name / "partial").mkdir(parents=True)
    source = work / "meercata.sources"
    source.write_text(
        f"Types: deb\nURIs: {CHANNEL}\nSuites: meercata\nComponents: main\n"
        f"Signed-By: {KEY}\nCheck-Valid-Until: yes\nValid-Until-Max: 2678400\n"
    )
    source.chmod(0o644)
    (work / "empty").touch()
    config = work / "apt.conf"
    config.write_text(f"""
Dir::Etc::Parts "{work}/empty.d";
Dir::Etc::main "{work}/empty";
Dir::Etc::sourcelist "{source}";
Dir::Etc::sourceparts "{work}/empty.d";
Dir::Etc::preferences "{work}/empty";
Dir::Etc::preferencesparts "{work}/empty.d";
Dir::Etc::netrc "{work}/empty";
Dir::Etc::netrcparts "{work}/empty.d";
Dir::State::lists "{work}/lists/";
Dir::State::extended_states "{work}/extended_states";
Dir::Cache::archives "{work}/archives/";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dir::Log "{work}/";
APT::Update::Error-Mode "any";
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Check-Date "true";
Acquire::Check-Valid-Until "true";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::https::AllowRedirect "false";
Acquire::https::Proxy "DIRECT";
Acquire::https::Timeout "10";
Acquire::Languages "none";
Acquire::Retries "0";
""")
    return config


def _candidate(record: str) -> dict[str, str]:
    # This channel publishes exactly one package and version at a time.
    fields = {}
    for row in record.splitlines():
        if row.startswith((" ", "\t")):
            continue
        name, sep, value = row.partition(":")
        if not sep or name in fields:
            raise UpdateError("Unexpected or ambiguous package index.")
        fields[name] = value.lstrip()
    version = fields.get("Version", "")
    if (fields.get("Package") != "meercata" or fields.get("Architecture") != "all"
            or not VERSION.fullmatch(version)
            or fields.get("Filename") != f"pool/main/m/meercata/meercata_{version}_all.deb"
            or not re.fullmatch("[a-f0-9]{64}", fields.get("SHA256", ""))
            or not re.fullmatch("[0-9]{1,9}", fields.get("Size", ""))
            or not 0 < int(fields["Size"]) <= MAX_PACKAGE):
        raise UpdateError("Unexpected package identity, size or digest in the signed index.")
    return fields


def check(work: Path) -> dict[str, str]:
    _trust_anchor()
    config = _apt_config(work)
    try:
        _run("/usr/bin/apt-get", "update", config=config)
        # Hide dpkg's installed version here so a stale mirror is distinguishable.
        record = _run("/usr/bin/apt-cache", "-o", f"Dir::State::status={work}/empty",
                      "show", "meercata", config=config)
    except UpdateError as exc:
        raise UpdateError("APT could not verify the private repository. Check HTTPS, "
                          "the clock, release expiry and the pinned signing key.") from exc
    return _candidate(record)


def _download(work: Path, row: dict[str, str]) -> Path:
    version = row["Version"]
    config = work / "apt.conf"
    target = f"meercata={version}"
    simulation = _run("/usr/bin/apt-get", "--simulate", "--only-upgrade", "--no-remove",
                      "--no-install-recommends", "install", target, config=config)
    plan = [line.split()[:2] for line in simulation.splitlines()
            if line.startswith(("Inst ", "Conf ", "Remv ", "Purg "))]
    if plan != [["Inst", "meercata"], ["Conf", "meercata"]]:
        raise UpdateError("APT did not plan a single Meercata upgrade.")
    folder = work / "download"
    folder.mkdir(mode=0o700)
    if os.geteuid() == 0:
        import pwd
        os.chown(folder, pwd.getpwnam("_apt").pw_uid, -1)
    _run("/usr/bin/apt-get", "download", target, config=config, cwd=folder, timeout=90)
    files = list(folder.glob("*.deb"))
    if len(files) != 1:
        raise UpdateError("Expected one downloaded package.")
    package = work / "verified.deb"
    with os.fdopen(os.open(files[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise UpdateError("Unexpected download file type.")
        data = src.read(int(row["Size"]) + 1)
    if len(data) != int(row["Size"]) or hashlib.sha256(data).hexdigest() != row["SHA256"]:
        raise UpdateError("Package does not match the signed index.")
    with package.open("xb") as stream:
        stream.write(data)
    package.chmod(0o600)
    for field, expected in (("Package", "meercata"), ("Version", version), ("Architecture", "all")):
        if _run("/usr/bin/dpkg-deb", "--field", str(package), field) != expected:
            raise UpdateError("Downloaded Debian package identity mismatch.")
    return package


def _unit(name: str) -> dict[str, str]:
    output = _run("/usr/bin/systemctl", "show", name,
                  "--property=LoadState,ActiveState,UnitFileState,MainPID,InvocationID")
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def _resume(before: dict[str, dict[str, str]]) -> None:
    failed = []
    for name, old in before.items():
        try:
            if old["ActiveState"] == "active":
                _run("/usr/bin/systemctl", "start", name)
            now = _unit(name)
            if any(now.get(k) != old.get(k) for k in ("ActiveState", "UnitFileState")):
                failed.append(name)
        except (OSError, UpdateError, subprocess.TimeoutExpired):
            failed.append(name)
    if failed:
        raise UpdateError("Check timer restoration for " + ", ".join(failed))


def _install(package: Path, current: str, version: str) -> None:
    with os.fdopen(os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+b") as lock:
        info = os.fstat(lock.fileno())
        if info.st_uid or not stat.S_ISREG(info.st_mode):
            raise UpdateError("Invalid controller lock.")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise UpdateError("The controller is busy. Retry when idle.") from exc
        if installed() != current:
            raise UpdateError("Installed version changed. Run a fresh check.")
        _run("/usr/lib/meercata/bin/meercata-package-lifecycle", "preinst-upgrade")
        sensor = _unit("suricata.service")
        before = {f"{base}.timer": _unit(f"{base}.timer") for base in TIMERS}
        if any(v.get("LoadState") != "loaded" or v.get("ActiveState") not in ("active", "inactive")
               for v in before.values()):
            raise UpdateError("Review unavailable or transitioning Meercata timers first.")
        active = [name for name, old in before.items() if old["ActiveState"] == "active"]
        # Record what to recover even if the host loses power during dpkg.
        receipt = Path(tempfile.mkdtemp(prefix="meercata-upgrade-", dir="/var/backups"))
        (receipt / "active-timers").write_text("".join(name + "\n" for name in active))
        applying = False
        try:
            for name in active:
                _run("/usr/bin/systemctl", "stop", name)
            deadline = time.monotonic() + 80
            for base in TIMERS:
                while _unit(base + ".service").get("ActiveState") not in ("inactive", "failed"):
                    if time.monotonic() >= deadline:
                        raise UpdateError("An existing Meercata worker is still active.")
                    time.sleep(1)
            if installed() != current:
                raise UpdateError("Package changed while waiting for workers.")
            applying = True
            _run("/usr/bin/dpkg", "--refuse-downgrade", "--skip-same-version", "--install",
                 str(package), timeout=180)
            if installed() != version:
                raise UpdateError("Unexpected installed version.")
            applying = False
            after = _unit("suricata.service")
            if any(sensor.get(k) != after.get(k) for k in ("MainPID", "InvocationID", "ActiveState")):
                raise UpdateError("Sensor identity changed. Review capture.")
        finally:
            if applying:
                raise UpdateError(f"Package installation interrupted. Timers paused for review. "
                                  f"Prior active timers are listed in {receipt}/active-timers")
            _resume(before)


def run_update(stdin: TextIO, stdout: TextIO, stderr: TextIO, *,
               expected_digest: str | None = None) -> int:
    try:
        current = installed()
        print(f"Installed Meercata {current}. Checking {CHANNEL}", file=stdout, flush=True)
        with tempfile.TemporaryDirectory(prefix="meercata-apt-", dir="/var/tmp") as name:
            work = Path(name)
            row = check(work)
            version = row["Version"]
            if expected_digest and row["SHA256"] != expected_digest:
                raise UpdateError("Published package differs from the reviewed bootstrap.")
            if version == current:
                print("Meercata is up to date on the signed private channel.", file=stdout)
                return 0
            try:
                _run("/usr/bin/dpkg", "--compare-versions", version, "gt", current)
            except UpdateError as exc:
                raise UpdateError("The signed repository is older than this installation. Refusing downgrade.") from exc
            print(f"Verified update available  {current} → {version}\nSHA-256  {row['SHA256']}", file=stdout)
            if os.geteuid() != 0 or not stdin.isatty() or not stdout.isatty():
                print("To install, run sudo /usr/bin/meercata --update in a terminal.", file=stdout)
                return 0
            print("Install this update and briefly pause Meercata timers? [y/N] ",
                  file=stdout, end="", flush=True)
            if stdin.readline().strip().lower() not in {"yes", "y"}:
                print("Cancelled. No packages or services changed.", file=stdout)
                return 0
            package = _download(work, row)
            _install(package, current, version)
            print(f"Installed Meercata {version}. Timer states restored.", file=stdout)
            return 0
    except UpdateError as exc:
        print(f"meercata: {exc}", file=stderr)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"meercata: update unavailable ({type(exc).__name__}).", file=stderr)
    except KeyboardInterrupt:
        return 130
    return 3
