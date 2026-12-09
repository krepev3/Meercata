import io
import json

import pytest

from tools import qualify_ids_lifecycle_vm as qualifier


def test_lifecycle_vm_guard_refuses_wrong_confirmation_before_any_mutation(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("platform/package/action ran before confirmation")

    monkeypatch.setattr(qualifier, "platform_guard", forbidden)
    monkeypatch.setattr(qualifier, "installed", forbidden)
    assert qualifier.main(["prepare", "--confirmation", "wrong", "--image-sha512", "0" * 128,
                           "--package-sha256", "0" * 64]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "failed"


def test_lifecycle_vm_guard_refuses_unapproved_image_before_package_access(monkeypatch, capsys):
    monkeypatch.setattr(qualifier, "installed", lambda *args: pytest.fail("package access preceded platform guard"))
    assert qualifier.main(["prepare", "--confirmation", qualifier.CONFIRMATION,
                           "--image-sha512", "0" * 128, "--package-sha256", "0" * 64]) == 1
    assert "identity is invalid" in json.loads(capsys.readouterr().out)["error"]
