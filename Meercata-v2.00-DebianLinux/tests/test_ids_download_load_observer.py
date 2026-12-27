import io
import json
from types import SimpleNamespace

import pytest

from tools import observe_ids_download_load as observer


def transfer(**changes):
    return {"curl_exit_code": 0, "http_status": 206, "requested_bytes": 15_000_000,
            "downloaded_bytes": 15_000_000, "seconds": 120.5,
            "bytes_per_second": 124_000, "limit_bytes_per_second": 125_000, **changes}


def test_transfer_requires_bounded_complete_response_and_achieved_rate():
    observer.validate_transfer(transfer())
    for changes in [
        {"curl_exit_code": 28}, {"http_status": 200}, {"http_status": 403},
        {"downloaded_bytes": 14_000_000}, {"seconds": 0},
        {"bytes_per_second": 100_000}, {"bytes_per_second": float("nan")},
    ]:
        with pytest.raises(RuntimeError):
            observer.validate_transfer(transfer(**changes))


def health(packets, drops=0, cpu=2.0, rss=3.0, status="healthy", source="iface-stat"):
    return {"status": status, "exit_code": 0 if status == "healthy" else 2,
            "checks": [
                {"id": "packet_loss", "required": True, "status": status, "summary": "capture",
                 "observed": {"packets": packets, "drops": drops, "source": source}},
                {"id": "process_resources", "required": True, "status": "healthy",
                 "summary": "resources", "observed": {"cpu_percent": cpu, "rss_percent": rss}},
            ]}


def sample(report):
    return {"profile_mbps": 1, "health": report}


def test_summary_uses_interval_drops_and_ignores_unsampled_initial_cpu():
    rows = [sample(health(100, drops=5, cpu=None)), sample(health(200, drops=6, cpu=7.0)),
            sample(health(300, drops=6, cpu=3.0, rss=3.2))]
    result = observer.summarize(rows)
    assert result["capture_packet_delta"] == 200
    assert result["capture_drop_delta"] == 1
    assert result["interval_capture_drop_percent"] == 0.5
    assert result["sampled_cpu_peak_percent_one_core"] == 7.0
    assert result["sampled_rss_peak_percent_host_ram"] == 3.2


@pytest.mark.parametrize("reports", [
    [],
    [health(100), health(200, status="critical")],
    [health(100), health(99)],
    [health(100, drops=1), health(200, drops=0)],
    [health(100, drops=101), health(200, drops=101)],
    [health(100), health(101, drops=2), health(200, drops=2)],
    [health(100), health(200, source="dump-counters")],
    [health(100), health(100)],
    [health(100, cpu=None), health(200, cpu=None)],
    [health(100), health(200, rss=float("inf"))],
])
def test_unqualified_or_inconsistent_samples_cannot_pass_summary(reports):
    with pytest.raises(RuntimeError):
        observer.summarize([sample(report) for report in reports])


def test_nonhealthy_sample_is_preserved_then_aborts_collection():
    value = health(100, status="critical")
    service = SimpleNamespace(collect=lambda: SimpleNamespace(to_dict=lambda: value))
    stream, samples = io.StringIO(), []
    with pytest.raises(RuntimeError, match="Health left"):
        observer.collect_sample(service, stream, samples, 3)
    assert json.loads(stream.getvalue())["health"]["status"] == "critical"
    assert len(samples) == 1


def test_unprivileged_guard_precedes_installed_imports_and_downloads(monkeypatch, capsys):
    monkeypatch.setattr(observer.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(observer, "observe", lambda: pytest.fail("unexpected host access"))
    assert observer.main([]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"


def test_profile_payload_budget_and_nominal_duration():
    assert sum(profile[2] for profile in observer.PROFILES) == 135_000_000
    assert all(size / rate == 120 for _, rate, size in observer.PROFILES)
