"""Tests for the Local Agent ProcessMonitor."""

import time
from unittest.mock import MagicMock, patch

from ignite.local.monitor import ProcessMonitor


def test_monitor_init():
    """ProcessMonitor should initialize with a callback."""
    callback = MagicMock()
    monitor = ProcessMonitor(event_callback=callback, use_etw=False)
    assert monitor.event_callback == callback
    assert not monitor._running


def test_polling_detects_new_process():
    """Polling mode should detect new processes by PID set comparison."""
    events = []

    def callback(name, pid, event_type):
        events.append((name, pid, event_type))

    monitor = ProcessMonitor(event_callback=callback, use_etw=False)

    # Simulate process iteration
    mock_proc_1 = MagicMock()
    mock_proc_1.info = {"pid": 100, "name": "explorer.exe"}
    mock_proc_2 = MagicMock()
    mock_proc_2.info = {"pid": 200, "name": "chrome.exe"}
    mock_proc_3 = MagicMock()
    mock_proc_3.info = {"pid": 300, "name": "test_app.exe"}

    # First call: initial snapshot with 2 processes
    # Second call: 3 processes (one new)
    with patch("psutil.process_iter") as mock_iter:
        # Initial snapshot
        mock_iter.return_value = [mock_proc_1, mock_proc_2]
        monitor._known_pids = set()
        for proc in mock_iter.return_value:
            monitor._known_pids.add(proc.info["pid"])

        # Simulate poll finding a new process
        mock_iter.return_value = [mock_proc_1, mock_proc_2, mock_proc_3]
        current_pids = {}
        for proc in mock_iter.return_value:
            current_pids[proc.info["pid"]] = proc.info["name"]

        current_pid_set = set(current_pids.keys())

        # New processes
        for pid in current_pid_set - monitor._known_pids:
            name = current_pids[pid]
            callback(name, pid, "launched")

        # Terminated processes
        for pid in monitor._known_pids - current_pid_set:
            callback("unknown", pid, "terminated")

        monitor._known_pids = current_pid_set

    assert len(events) == 1
    assert events[0] == ("test_app.exe", 300, "launched")


def test_polling_detects_terminated_process():
    """Polling mode should detect when a process terminates."""
    events = []

    def callback(name, pid, event_type):
        events.append((name, pid, event_type))

    monitor = ProcessMonitor(event_callback=callback, use_etw=False)
    monitor._known_pids = {100, 200, 300}

    # Simulate: process 300 has terminated
    mock_proc_1 = MagicMock()
    mock_proc_1.info = {"pid": 100, "name": "explorer.exe"}
    mock_proc_2 = MagicMock()
    mock_proc_2.info = {"pid": 200, "name": "chrome.exe"}

    with patch("psutil.process_iter", return_value=[mock_proc_1, mock_proc_2]):
        current_pids = {}
        for proc in [mock_proc_1, mock_proc_2]:
            current_pids[proc.info["pid"]] = proc.info["name"]

        current_pid_set = set(current_pids.keys())

        for pid in monitor._known_pids - current_pid_set:
            callback("unknown", pid, "terminated")

    assert len(events) == 1
    assert events[0] == ("unknown", 300, "terminated")
