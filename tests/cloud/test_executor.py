"""Tests for the Cloud Agent test executor."""

from ignite.common.models import AppTestResult, MetricsSnapshot, SafetyVerdict, TestStatus
from ignite.cloud.services.executor import _analyze_network, _determine_verdict
from ignite.common.models import (
    CpuSnapshot,
    MemorySnapshot,
    NetworkConnection,
    NetworkSnapshot,
)


def _make_snapshot(
    bytes_sent=1000,
    bytes_recv=2000,
    outbound_connections=None,
    cpu_pct=20.0,
    mem_used=4 * 1024**3,
):
    """Helper to create a snapshot for testing."""
    return MetricsSnapshot(
        timestamp=1000.0,
        cpu=CpuSnapshot(percent_overall=cpu_pct, percent_per_core=[cpu_pct], core_count=4),
        memory=MemorySnapshot(
            total_bytes=16 * 1024**3,
            available_bytes=16 * 1024**3 - mem_used,
            used_bytes=mem_used,
            percent=(mem_used / (16 * 1024**3)) * 100,
        ),
        network=NetworkSnapshot(
            bytes_sent=bytes_sent,
            bytes_recv=bytes_recv,
            packets_sent=10,
            packets_recv=20,
            outbound_connections=outbound_connections or [],
        ),
    )


def test_analyze_network_clean():
    """No flags should be raised for normal network activity."""
    before = _make_snapshot(bytes_sent=100)
    after = _make_snapshot(bytes_sent=200)
    flags = _analyze_network(before, after, [])
    assert flags == []


def test_analyze_network_suspicious_port():
    """Connections to suspicious ports should be flagged."""
    suspicious_conn = NetworkConnection(
        remote_address="10.0.0.1",
        remote_port=4444,  # Common reverse shell port
        status="ESTABLISHED",
        pid=999,
    )
    before = _make_snapshot()
    after = _make_snapshot(outbound_connections=[suspicious_conn])
    flags = _analyze_network(before, after, [])
    assert len(flags) >= 1
    assert "Suspicious" in flags[0]
    assert "4444" in flags[0]


def test_analyze_network_large_transfer():
    """Large data transfers should be flagged."""
    before = _make_snapshot(bytes_sent=0)
    after = _make_snapshot(bytes_sent=100 * 1024 * 1024)  # 100 MB
    flags = _analyze_network(before, after, [])
    assert any("Large outbound" in f for f in flags)


def test_determine_verdict_safe():
    """Clean results should get SAFE verdict."""
    result = AppTestResult(
        test_id="test-1",
        app_name="safe_app.exe",
        status=TestStatus.COMPLETED,
        network_flags=[],
        filesystem_flags=[],
        metrics_diff={"cpu_delta": {"change": 5.0}, "memory_delta": {"change_bytes": 1024}},
    )
    verdict = _determine_verdict(result)
    assert verdict == SafetyVerdict.SAFE


def test_determine_verdict_suspicious():
    """Some network flags should result in SUSPICIOUS verdict."""
    result = AppTestResult(
        test_id="test-2",
        app_name="suspicious_app.exe",
        status=TestStatus.COMPLETED,
        network_flags=["Large outbound data transfer: 75.0 MB sent"],
        filesystem_flags=[],
        metrics_diff={"cpu_delta": {"change": 5.0}, "memory_delta": {"change_bytes": 1024}},
    )
    verdict = _determine_verdict(result)
    assert verdict == SafetyVerdict.SUSPICIOUS


def test_determine_verdict_dangerous():
    """Banned directory writes + suspicious connections should be DANGEROUS."""
    result = AppTestResult(
        test_id="test-3",
        app_name="malware.exe",
        status=TestStatus.COMPLETED,
        network_flags=["Suspicious outbound connection to 10.0.0.1:4444"],
        filesystem_flags=["Banned directory write: C:\\Windows\\System32\\evil.dll"],
        metrics_diff={"cpu_delta": {"change": 80.0}, "memory_delta": {"change_bytes": 1024}},
    )
    verdict = _determine_verdict(result)
    assert verdict == SafetyVerdict.DANGEROUS
