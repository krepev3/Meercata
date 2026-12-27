from types import SimpleNamespace
import stat

import pytest

from tools import qualify_ids_network_recovery_vm as tool


def prerequisites(monkeypatch, *, release=None, mode=0o600, marker=True, virt="kvm"):
    calls = []
    monkeypatch.setattr(tool.os, "geteuid", lambda: 0)
    monkeypatch.setattr(tool.platform, "freedesktop_os_release",
                        lambda: release or {"ID": "debian", "VERSION_ID": "13"})
    monkeypatch.setattr(tool, "MARKER", SimpleNamespace(
        lstat=lambda: SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=0),
        read_text=lambda: "MEERCATA DISPOSABLE NETWORK RECOVERY VM" if marker else "foreign",
    ))
    monkeypatch.setattr(tool, "run", lambda argv: calls.append(argv) or virt)
    return calls


def test_confirmation_refusal_precedes_any_system_operation(monkeypatch):
    calls = prerequisites(monkeypatch)
    with pytest.raises(RuntimeError, match="confirmation"):
        tool.require_guest("wrong")
    assert calls == []


def test_unprivileged_caller_is_refused(monkeypatch):
    calls = prerequisites(monkeypatch)
    monkeypatch.setattr(tool.os, "geteuid", lambda: 1000)
    with pytest.raises(RuntimeError, match="root required"):
        tool.require_guest(tool.CONFIRMATION)
    assert calls == []


def test_laptop_platform_is_refused_before_system_operations(monkeypatch):
    calls = prerequisites(monkeypatch, release={"ID": "kali", "VERSION_ID": "2026"})
    with pytest.raises(RuntimeError, match="Debian 13"):
        tool.require_guest(tool.CONFIRMATION)
    assert calls == []


@pytest.mark.parametrize("options", [{"mode": 0o644}, {"marker": False}])
def test_foreign_or_exposed_marker_is_refused(monkeypatch, options):
    calls = prerequisites(monkeypatch, **options)
    with pytest.raises(RuntimeError, match="guest marker"):
        tool.require_guest(tool.CONFIRMATION)
    assert calls == []


def test_non_vm_is_refused_even_with_marker(monkeypatch):
    calls = prerequisites(monkeypatch, virt="none")
    with pytest.raises(RuntimeError, match="QEMU/KVM"):
        tool.require_guest(tool.CONFIRMATION)
    assert calls == [["/usr/bin/systemd-detect-virt", "--vm"]]


def test_marked_guest_passes_without_a_service_mutation(monkeypatch):
    calls = prerequisites(monkeypatch)
    tool.require_guest(tool.CONFIRMATION)
    assert calls == [["/usr/bin/systemd-detect-virt", "--vm"]]
