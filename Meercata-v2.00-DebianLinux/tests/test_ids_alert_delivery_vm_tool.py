import hashlib
import json
from types import SimpleNamespace

import pytest

from tools import qualify_ids_alert_delivery_vm as qualifier


@pytest.mark.parametrize("phase", ["prepare", "verify", "collector"])
def test_confirmation_precedes_platform_package_or_actions(monkeypatch, capsys, phase):
    def forbidden(*args):
        pytest.fail("qualification accessed the host before confirmation")
    for name in ("platform_guard", "installed", "prepare", "verify", "serve_collector"):
        monkeypatch.setattr(qualifier, name, forbidden)
    assert qualifier.main([phase, "--confirmation", "wrong", "--image-sha512", "0" * 128,
                           "--package-sha256", "0" * 64]) == 1
    assert "confirmation" in json.loads(capsys.readouterr().out)["error"]


def test_unapproved_image_is_refused_before_package_or_mutation(monkeypatch, capsys):
    monkeypatch.setattr(qualifier, "installed", lambda *args: pytest.fail("package read preceded platform guard"))
    assert qualifier.main(["prepare", "--confirmation", qualifier.CONFIRMATION,
                           "--image-sha512", "0" * 128, "--package-sha256", "0" * 64]) == 1
    assert "identity is invalid" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("digest", ["../package", "A" * 64, "0" * 63])
def test_noncanonical_package_digest_is_rejected_before_filesystem_reads(digest, monkeypatch):
    monkeypatch.setattr(qualifier.Path, "read_bytes", lambda *args: pytest.fail("artifact read preceded digest validation"))
    with pytest.raises(ValueError, match="canonical SHA-256"):
        qualifier.installed(digest)


def test_reboot_verification_refuses_changed_artifact_before_any_mutation(monkeypatch):
    monkeypatch.setattr(qualifier, "read_json", lambda _: {"package_sha256": "a" * 64})
    monkeypatch.setattr(qualifier, "run", lambda *args: pytest.fail("changed artifact reached a command"))
    with pytest.raises(AssertionError):
        qualifier.verify(qualifier.Checks(), "b" * 64)


def test_reboot_verification_refuses_changed_qualifier_before_commands(monkeypatch):
    monkeypatch.setattr(qualifier, "read_json", lambda _: {"package_sha256": "a" * 64, "qualifier_sha256": "0" * 64})
    monkeypatch.setattr(qualifier, "run", lambda *args: pytest.fail("changed qualifier reached a command"))
    with pytest.raises(AssertionError):
        qualifier.verify(qualifier.Checks(), "a" * 64)


def test_reboot_verification_refuses_same_boot_before_integrity_or_commands(monkeypatch):
    marker = {"package_sha256": "a" * 64, "qualifier_sha256": hashlib.sha256(qualifier.Path(qualifier.__file__).read_bytes()).hexdigest(),
              "boot_id": "same-boot"}
    monkeypatch.setattr(qualifier, "read_json", lambda _: marker)
    monkeypatch.setattr(qualifier.Path, "read_text", lambda *args: "same-boot\n")
    monkeypatch.setattr(qualifier, "inventory", lambda: pytest.fail("same boot passed the reboot guard"))
    monkeypatch.setattr(qualifier, "run", lambda *args: pytest.fail("same boot reached a command"))
    with pytest.raises(AssertionError):
        qualifier.verify(qualifier.Checks(), "a" * 64)


@pytest.mark.parametrize("uid,invocation,accepted", [(999, "abcd", True), (0, "abcd", False), (999, None, False)])
def test_journal_evidence_requires_service_identity_and_invocation(monkeypatch, uid, invocation, accepted):
    row = {"MESSAGE": json.dumps({"status": "alert-delivery-run"}), "_UID": str(uid),
           "_SYSTEMD_UNIT": qualifier.UNIT, "__MONOTONIC_TIMESTAMP": "12345"}
    if invocation:
        row["_SYSTEMD_INVOCATION_ID"] = invocation
    monkeypatch.setattr(qualifier, "run", lambda *args: json.dumps(row))
    monkeypatch.setattr(qualifier.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=999))
    if accepted:
        assert qualifier.journal_reports("test-cursor")[0]["invocation_id"] == invocation
    else:
        with pytest.raises(AssertionError):
            qualifier.journal_reports("test-cursor")
