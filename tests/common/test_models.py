"""Tests for Pydantic data models."""

import time

from ignite.common.models import (
    AppTestResult,
    CpuSnapshot,
    LocalAgentReport,
    MemorySnapshot,
    MetricsSnapshot,
    NetworkConnection,
    NetworkSnapshot,
    SafetyVerdict,
    TestStatus,
)


def _make_snapshot() -> MetricsSnapshot:
    """Create a sample MetricsSnapshot for testing."""
    return MetricsSnapshot(
        timestamp=time.time(),
        cpu=CpuSnapshot(
            percent_overall=25.5,
            percent_per_core=[20.0, 30.0, 25.0, 27.0],
            core_count=4,
            frequency_mhz=3600.0,
        ),
        memory=MemorySnapshot(
            total_bytes=16 * 1024**3,
            available_bytes=8 * 1024**3,
            used_bytes=8 * 1024**3,
            percent=50.0,
        ),
        network=NetworkSnapshot(
            bytes_sent=1000,
            bytes_recv=2000,
            packets_sent=10,
            packets_recv=20,
            active_connections=[
                NetworkConnection(
                    remote_address="93.184.216.34",
                    remote_port=443,
                    status="ESTABLISHED",
                    pid=1234,
                )
            ],
            outbound_connections=[
                NetworkConnection(
                    remote_address="93.184.216.34",
                    remote_port=443,
                    status="ESTABLISHED",
                    pid=1234,
                )
            ],
        ),
    )


def test_metrics_snapshot_serialization():
    """MetricsSnapshot should round-trip through JSON."""
    snapshot = _make_snapshot()
    json_str = snapshot.model_dump_json()
    restored = MetricsSnapshot.model_validate_json(json_str)

    assert restored.cpu.percent_overall == 25.5
    assert restored.cpu.core_count == 4
    assert restored.memory.percent == 50.0
    assert len(restored.network.active_connections) == 1
    assert restored.network.active_connections[0].remote_port == 443


def test_app_test_result_defaults():
    """AppTestResult should have sensible defaults."""
    result = AppTestResult(
        test_id="test-123",
        app_name="notepad.exe",
        status=TestStatus.PENDING,
    )
    assert result.verdict is None
    assert result.before_snapshot is None
    assert result.during_snapshots == []
    assert result.network_flags == []
    assert result.filesystem_flags == []


def test_app_test_result_with_verdict():
    """AppTestResult should serialize with all fields populated."""
    result = AppTestResult(
        test_id="test-456",
        app_name="malware.exe",
        exe_hash="abc123",
        status=TestStatus.COMPLETED,
        verdict=SafetyVerdict.DANGEROUS,
        before_snapshot=_make_snapshot(),
        after_snapshot=_make_snapshot(),
        network_flags=["Suspicious outbound connection to 10.0.0.1:4444"],
        filesystem_flags=["Banned directory write: C:\\Windows\\System32\\evil.dll"],
    )
    json_str = result.model_dump_json()
    restored = AppTestResult.model_validate_json(json_str)

    assert restored.verdict == SafetyVerdict.DANGEROUS
    assert restored.status == TestStatus.COMPLETED
    assert len(restored.network_flags) == 1
    assert "Suspicious" in restored.network_flags[0]


def test_local_agent_report():
    """LocalAgentReport should serialize correctly."""
    report = LocalAgentReport(
        machine_id="machine-001",
        app_name="chrome.exe",
        target_pid=5678,
        snapshot=_make_snapshot(),
        phase="during",
    )
    json_str = report.model_dump_json()
    restored = LocalAgentReport.model_validate_json(json_str)

    assert restored.machine_id == "machine-001"
    assert restored.phase == "during"
    assert restored.target_pid == 5678


def test_safety_verdict_enum():
    """SafetyVerdict enum values should match expected strings."""
    assert SafetyVerdict.SAFE == "safe"
    assert SafetyVerdict.SUSPICIOUS == "suspicious"
    assert SafetyVerdict.DANGEROUS == "dangerous"


def test_test_status_enum():
    """TestStatus enum should have all expected states."""
    statuses = [s.value for s in TestStatus]
    assert "pending" in statuses
    assert "running" in statuses
    assert "completed" in statuses
    assert "failed" in statuses
