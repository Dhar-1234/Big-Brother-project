"""Tests for the Local Agent AppWatcher."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ignite.local.watcher import AppWatcher


@pytest.fixture
def mock_backend():
    """Create a mock backend client."""
    client = AsyncMock()
    client.submit_local_report = AsyncMock()
    return client


@pytest.fixture
def watcher(mock_backend):
    """Create an AppWatcher with mocked dependencies."""
    return AppWatcher(
        app_name="test_app.exe",
        target_pid=1234,
        backend_client=mock_backend,
        machine_id="test-machine",
        metrics_interval=0.1,  # Fast for testing
    )


@pytest.mark.asyncio
async def test_before_check(watcher, mock_backend):
    """run_before_check should collect a snapshot and report it."""
    with patch.object(watcher.collector, "collect_snapshot") as mock_collect:
        mock_collect.return_value = MagicMock()
        snapshot = await watcher.run_before_check()
        assert snapshot is not None
        mock_backend.submit_local_report.assert_called_once()

        # Verify the report was sent with phase="before"
        call_args = mock_backend.submit_local_report.call_args
        report = call_args[0][0]
        assert report.phase == "before"
        assert report.app_name == "test_app.exe"
        assert report.target_pid == 1234


@pytest.mark.asyncio
async def test_after_check(watcher, mock_backend):
    """run_after_check should collect final metrics."""
    snapshot = await watcher.run_after_check()
    assert snapshot is not None
    mock_backend.submit_local_report.assert_called_once()

    call_args = mock_backend.submit_local_report.call_args
    report = call_args[0][0]
    assert report.phase == "after"


@pytest.mark.asyncio
async def test_during_monitoring_exits_when_process_dies(watcher, mock_backend):
    """run_during_monitoring should exit when the target process terminates."""
    call_count = 0

    def mock_pid_exists(pid):
        nonlocal call_count
        call_count += 1
        return call_count <= 2  # Process "alive" for 2 checks, then "dies"

    with patch("psutil.pid_exists", side_effect=mock_pid_exists):
        with patch.object(watcher.collector, "collect_snapshot", return_value=MagicMock()):
            await watcher.run_during_monitoring()

    # Should have collected snapshots during the alive period
    assert watcher.during_count >= 1
    assert mock_backend.submit_local_report.call_count >= 1


@pytest.mark.asyncio
async def test_report_failure_handled_gracefully(watcher, mock_backend):
    """Failed backend reports should not crash the watcher."""
    mock_backend.submit_local_report.side_effect = Exception("Connection refused")

    # Should not raise even though reporting fails
    with patch.object(watcher.collector, "collect_snapshot", return_value=MagicMock()):
        snapshot = await watcher.run_before_check()
        assert snapshot is not None
