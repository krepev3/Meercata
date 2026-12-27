"""Build a disposable APT archive for isolated HTTPS tests."""
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
POOL = Path("pool/main/m/meercata")
SUITE = Path("dists/meercata")


def run(*args, cwd="/", secret=None):
    result = subprocess.run(args, cwd=cwd, env=ENV, timeout=120,
                            input=secret or b"", capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode}).")
    return result.stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def put(path, content, *, immutable=False):
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if immutable and path.exists():
        if path.read_bytes() != content:
            raise RuntimeError("Refusing to replace an existing immutable package or key.")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(content)
        temp.flush()
        os.fsync(temp.fileno())
        os.fchmod(temp.fileno(), 0o644)
    os.replace(temp.name, path)


def signing_key(home, secret, *, create):
    gpg = ("/usr/bin/gpg", "--homedir", str(home), "--batch")
    if create:
        run(*gpg, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
            "--quick-generate-key", "Meercata Private Development Archive", "ed25519",
            "sign", "2y", secret=secret)
    keys = run(*gpg, "--with-colons", "--list-secret-keys").decode().splitlines()
    fprs = [row.split(":")[9] for row in keys if row.startswith("fpr:")]
    if len(fprs) != 1 or not re.fullmatch("[A-F0-9]{40}", fprs[0]):
        raise RuntimeError("Expected exactly one dedicated archive signer.")
    public = run(*gpg, "--export-options", "export-minimal", "--export", fprs[0])
    if not public:
        raise RuntimeError("Missing signing public key.")
    return fprs[0], public


def stage(folder, data, version, home, fingerprint, public, secret, *, now=None):
    """Create one signed snapshot and verify the actual signer before publication."""
    arch = run("/usr/bin/dpkg", "--print-architecture").decode().strip()
    binary = Path(f"main/binary-{arch}")
    target = folder / POOL / f"meercata_{version}_all.deb"
    put(target, data)
    for field, expected in (("Package", "meercata"), ("Version", version), ("Architecture", "all")):
        if run("/usr/bin/dpkg-deb", "--field", str(target), field).decode().strip() != expected:
            raise RuntimeError("Invalid Meercata package identity.")
    index = run("/usr/bin/apt-ftparchive", "packages", "pool/main", cwd=folder)
    if f"SHA256: {digest(data)}\n".encode() not in index:
        raise RuntimeError("The package hash is missing from the APT index.")
    entries = []
    for name, payload in (("Packages", index), ("Packages.gz", gzip.compress(index, mtime=0))):
        put(folder / SUITE / binary / name, payload)
        put(folder / SUITE / binary / "by-hash/SHA256" / digest(payload), payload)
        entries.append(f" {digest(payload)} {len(payload):16d} {binary}/{name}")
    now = now or datetime.now(timezone.utc)
    until = now + timedelta(days=30)
    release = "\n".join([
        "Origin: Meercata", "Label: Meercata Private Development",
        "Suite: meercata", "Codename: meercata",
        f"Date: {format_datetime(now, usegmt=True)}",
        f"Valid-Until: {format_datetime(until, usegmt=True)}",
        f"Architectures: {arch}", "Components: main", "Acquire-By-Hash: yes",
        "SHA256:", *entries, "",
    ]).encode("ascii")
    path = folder / SUITE / "Release"
    put(path, release)
    signed = path.with_name("InRelease")
    run("/usr/bin/gpg", "--homedir", str(home), "--batch", "--pinentry-mode", "loopback",
        "--passphrase-fd", "0", "--local-user", fingerprint, "--digest-algo", "SHA256",
        "--output", str(signed), "--clearsign", str(path), secret=secret)
    ring = folder / "archive.gpg"
    put(ring, public)
    verified = folder / "verified"
    owner = run("/usr/bin/sqv", "--keyring", str(ring), "--output", str(verified),
                "--cleartext", str(signed)).decode().strip()
    if owner != fingerprint or verified.read_bytes().rstrip(b"\n") != release.rstrip(b"\n"):
        raise RuntimeError("Signature verification failed.")
    return until


def publish(folder, root):
    # The signed pointer becomes visible last. Keep older hash-addressed
    # indexes and package files for clients that started before this publish.
    for base in (POOL, SUITE / "main"):
        for path in sorted((folder / base).rglob("*")):
            if path.is_file():
                rel = path.relative_to(folder)
                put(root / rel, path.read_bytes(), immutable=base == POOL or "by-hash" in rel.parts)
    for name in ("Release", "InRelease"):
        put(root / SUITE / name, (folder / SUITE / name).read_bytes())
