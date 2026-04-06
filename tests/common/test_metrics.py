"""Tests for MetricsCollector."""

from unittest.mock import MagicMock, patch

from ignite.common.metrics import MetricsCollector
from ignite.common.models import CpuSnapshot, MemorySnapshot, MetricsSnapshot, NetworkSnapshot


def _make_mock_snapshot(cpu_pct=20.0, mem_used=4 * 1024**3, net_sent=1000, net_recv=2000):
    """Create a mock MetricsSnapshot for diff testing."""
    return MetricsSnapshot(
        timestamp=1000.0,
        cpu=CpuSnapshot(
            percent_overall=cpu_pct,
            percent_per_core=[cpu_pct],
            core_count=4,
        ),
        memory=MemorySnapshot(
            total_bytes=16 * 1024**3,
            available_bytes=16 * 1024**3 - mem_used,
            used_bytes=mem_used,
            percent=(mem_used / (16 * 1024**3)) * 100,
        ),
        network=NetworkSnapshot(
            bytes_sent=net_sent,
            bytes_recv=net_recv,
            packets_sent=10,
            packets_recv=20,
        ),
    )


def test_collector_init_system_wide():
    """MetricsCollector with no target_pid should be system-wide."""
    collector = MetricsCollector()
    assert collector.target_pid is None


def test_collector_init_with_pid():
    """MetricsCollector with target_pid should focus on that process."""
    collector = MetricsCollector(target_pid=1234)
    assert collector.target_pid == 1234


def test_diff_computes_deltas():
    """diff() should correctly compute deltas between two snapshots."""
    collector = MetricsCollector()

    before = _make_mock_snapshot(cpu_pct=10.0, mem_used=2 * 1024**3, net_sent=100, net_recv=200)
    before.timestamp = 1000.0

    after = _make_mock_snapshot(cpu_pct=60.0, mem_used=6 * 1024**3, net_sent=5000, net_recv=10000)
    after.timestamp = 1010.0

    diff = collector.diff(before, after)

    assert diff["duration_seconds"] == 10.0
    assert diff["cpu_delta"]["change"] == 50.0
    assert diff["memory_delta"]["change_bytes"] == 4 * 1024**3
    assert diff["network_delta"]["bytes_sent"] == 4900
    assert diff["network_delta"]["bytes_recv"] == 9800


def test_diff_filesystem():
    """diff_filesystem() should detect created, deleted, and modified files."""
    from ignite.common.models import FileSystemSnapshot

    collector = MetricsCollector()

    before = FileSystemSnapshot(
        directory_tree={
            "C:\\sandbox\\old.txt": 100,
            "C:\\sandbox\\modified.txt": 200,
        },
        total_footprint_bytes=300,
    )

    after = FileSystemSnapshot(
        directory_tree={
            "C:\\sandbox\\modified.txt": 500,
            "C:\\sandbox\\new.exe": 1000,
        },
        total_footprint_bytes=1500,
    )

    result = collector.diff_filesystem(before, after)

    change_types = {c.path: c.change_type for c in result.file_changes}
    assert change_types["C:\\sandbox\\new.exe"] == "created"
    assert change_types["C:\\sandbox\\old.txt"] == "deleted"
    assert change_types["C:\\sandbox\\modified.txt"] == "modified"


@patch("psutil.cpu_percent", return_value=35.0)
@patch("psutil.cpu_freq", return_value=MagicMock(current=3600.0))
@patch("psutil.cpu_count", return_value=8)
def test_collect_cpu(mock_count, mock_freq, mock_percent):
    """_collect_cpu should return a CpuSnapshot from psutil."""
    with patch("psutil.cpu_percent", side_effect=[35.0, [30.0, 40.0, 35.0, 35.0, 30.0, 40.0, 35.0, 35.0]]):
        collector = MetricsCollector()
        cpu = collector._collect_cpu()
        assert isinstance(cpu, CpuSnapshot)
        assert cpu.core_count == 8


@patch("psutil.virtual_memory")
def test_collect_memory(mock_vm):
    """_collect_memory should return a MemorySnapshot from psutil."""
    mock_vm.return_value = MagicMock(
        total=16 * 1024**3,
        available=8 * 1024**3,
        used=8 * 1024**3,
        percent=50.0,
    )
    collector = MetricsCollector()
    mem = collector._collect_memory()
    assert isinstance(mem, MemorySnapshot)
    assert mem.percent == 50.0
    assert mem.total_bytes == 16 * 1024**3
