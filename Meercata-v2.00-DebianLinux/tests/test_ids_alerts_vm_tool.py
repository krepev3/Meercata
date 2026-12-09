import pytest

from tools import qualify_ids_alerts_vm as qualifier


@pytest.mark.parametrize("confirmation,image", [
    ("", qualifier.IMAGE_SHA512),
    (qualifier.CONFIRMATION, "0" * 128),
])
def test_vm_tool_rejects_unapproved_confirmation_or_image_before_commands(monkeypatch, confirmation, image):
    monkeypatch.setattr(qualifier, "run", lambda *args, **kwargs: pytest.fail("guard executed a command"))
    with pytest.raises(ValueError, match="confirmation or image"):
        qualifier.guard(confirmation, image)


def test_vm_tool_refuses_unprivileged_execution_before_platform_commands(monkeypatch):
    monkeypatch.setattr(qualifier.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(qualifier, "run", lambda *args, **kwargs: pytest.fail("guard executed a command"))
    with pytest.raises(ValueError, match="effective root"):
        qualifier.guard(qualifier.CONFIRMATION, qualifier.IMAGE_SHA512)


def test_vm_tool_refuses_non_debian_host_before_virtualization_commands(monkeypatch):
    monkeypatch.setattr(qualifier.os, "geteuid", lambda: 0)
    monkeypatch.setattr(qualifier.os, "getegid", lambda: 0)
    monkeypatch.setattr(qualifier.platform, "freedesktop_os_release", lambda: {"ID": "kali", "VERSION_ID": "13"})
    monkeypatch.setattr(qualifier, "run", lambda *args, **kwargs: pytest.fail("guard executed a command"))
    with pytest.raises(ValueError, match="Debian 13"):
        qualifier.guard(qualifier.CONFIRMATION, qualifier.IMAGE_SHA512)


@pytest.mark.parametrize("virtualization,allowed", [("none", False), ("docker", False), ("kvm", True), ("qemu", True)])
def test_vm_tool_accepts_only_vm_platforms_and_executes_no_mutation(monkeypatch, virtualization, allowed):
    monkeypatch.setattr(qualifier.os, "geteuid", lambda: 0)
    monkeypatch.setattr(qualifier.os, "getegid", lambda: 0)
    monkeypatch.setattr(qualifier.platform, "freedesktop_os_release", lambda: {"ID": "debian", "VERSION_ID": "13"})
    monkeypatch.setattr(qualifier.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(qualifier.Path, "read_text", lambda self: "systemd\n")

    def run(argv):
        assert argv == ["/usr/bin/systemd-detect-virt", "--vm"]
        return virtualization + "\n"

    monkeypatch.setattr(qualifier, "run", run)
    if allowed:
        assert qualifier.guard(qualifier.CONFIRMATION, qualifier.IMAGE_SHA512)["virtualization"] == virtualization
    else:
        with pytest.raises(ValueError, match="KVM/QEMU"):
            qualifier.guard(qualifier.CONFIRMATION, qualifier.IMAGE_SHA512)


def test_read_only_gate_preserves_precreated_directories_and_detects_new_data(tmp_path, monkeypatch):
    root = tmp_path / "monitor"
    (root / "outbox").mkdir(parents=True)
    (root / "dead-letter").mkdir()
    monkeypatch.setattr(qualifier, "MONITOR_ROOTS", (root,))
    before = qualifier.monitor_inventory()
    assert set(before) == {str(root / "outbox"), str(root / "dead-letter")}
    assert qualifier.monitor_inventory() == before
    (root / "state.json").write_text('{"sequence":1}\n')
    after = qualifier.monitor_inventory()
    assert after != before
    (root / "state.json").write_text('{"sequence":2}\n')
    assert qualifier.monitor_inventory() != after
