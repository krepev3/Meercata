"""Production guards must also work with the package's sticky data parent."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from meercata.package_builder import ProductionPackageBuilder

ROOT = Path(__file__).parents[1]


def test_root_private_interface_workflow_under_real_production_permissions(tmp_path):
    executable = shutil.which("unshare")
    if executable is None:
        pytest.skip("production permission fixture needs unshare")
    probe = subprocess.run([executable, "--user", "--map-root-user", "/usr/bin/true"],
                           capture_output=True, text=True, timeout=10)
    if probe.returncode:
        pytest.skip("unprivileged user namespaces are unavailable on this host")
    stage = tmp_path / "root"
    ProductionPackageBuilder(ROOT, stage).stage()
    (stage / ".meercata-interface-fixture").write_text("DISPOSABLE MEERCATA INTERFACE PERMISSION FIXTURE")
    result = subprocess.run([executable, "--user", "--map-root-user", sys.executable, "-B",
                            str(ROOT / "tools/qualify_ids_interface_namespace.py"), str(stage)],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "production-interface-permissions-qualified"
    assert report["production_guard_enabled"] is True
    assert report["uid"] == 0 and report["data_parent_mode"] == "0o1770"
    assert len(report["checks"]) == 5
    assert report["transactions"] == 4
