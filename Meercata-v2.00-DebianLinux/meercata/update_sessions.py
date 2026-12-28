"""Coordinate installed CLI sessions with the signed updater on Linux."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import select
import stat
import sys
import time
from typing import Iterator, TextIO

GATE = Path("/run/meercata-update.lock")
_session: int | None = None


class BusySession(Exception):
    """An existing client must finish before installation can proceed."""


def _open(flags: int) -> int:
    fd = os.open(GATE, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
    info = os.fstat(fd)
    if info.st_uid or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
        os.close(fd)
        raise PermissionError("Unsafe Meercata update lock")
    return fd


def start_session() -> None:
    """Take a shared lease before importing the rest of the installed CLI."""
    global _session
    try:
        _session = _open(os.O_RDONLY)
        fcntl.flock(_session, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Meercata is updating. Try again after installation.")
    except OSError:
        sys.exit("Cannot open the Meercata update lock. Check systemd-tmpfiles.")
    checkpoint()


def checkpoint() -> None:
    """Exit at an idle prompt or watch boundary, never mid-transaction."""
    if _session is None:
        return
    try:
        fcntl.lockf(_session, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        print("\nClosing this Meercata session for an update.", file=sys.stderr)
        raise SystemExit(0)
    fcntl.lockf(_session, fcntl.LOCK_UN)


def wait_for_input(stream: TextIO) -> None:
    if _session is not None and stream.isatty():
        while True:
            checkpoint()
            if select.select([stream], [], [], 0.5)[0]:
                return


def watch_sleep(seconds: float) -> None:
    if _session is None:
        time.sleep(seconds)
        return
    end = time.monotonic() + seconds
    while True:
        checkpoint()
        remaining = end - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.5, remaining))


def _legacy_clients(proc: Path = Path("/proc")) -> list[str]:
    """Check pre-coordination Debian launchers during a standalone bootstrap."""
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or entry.name == str(os.getpid()):
            continue
        try:
            with (entry / "cmdline").open("rb") as stream:
                argv = stream.read(256).split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if (os.path.basename(argv[0]).startswith(b"python3")
                and any(arg in (b"/usr/bin/meercata", b"/bin/meercata") for arg in argv[1:4])):
            found.append(entry.name)
    return found


@contextmanager
def exclusive(timeout: float = 30) -> Iterator[None]:
    """Announce closure, then wait for all the other CLI leases to drain.

    Linux record locks (lockf) and flock are independent on local /run.
    Only root can take the write lock. Both locks disappear on process exit.
    The controller lock serializes updaters. The caller is the updater itself.
    """
    if _session is None:
        legacy = _legacy_clients()
        if legacy:
            raise BusySession("Close existing Meercata menus and watches first (PID "
                              + ", ".join(legacy) + ").")
    fd = _open(os.O_RDWR | os.O_CREAT)
    try:
        os.fchmod(fd, 0o644)
        deadline = time.monotonic() + timeout
        if _session is not None:
            if not os.path.samestat(os.fstat(fd), os.fstat(_session)):
                raise BusySession("Update lock changed. Reopen Meercata and retry.")
            fcntl.flock(_session, fcntl.LOCK_UN)
        while True:
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BusySession("Close busy Meercata commands and retry. No package installed.") from None
                time.sleep(0.25)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
            if _session is not None:
                fcntl.flock(_session, fcntl.LOCK_SH | fcntl.LOCK_NB)
        finally:
            os.close(fd)
