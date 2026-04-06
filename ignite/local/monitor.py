"""
Process Monitor — Windows-native process detection.

Refactored from the original local.py and test.py ETW/WinEvent code.
Provides two monitoring layers:
  1. ETW (Event Tracing for Windows) — kernel-level process launch/termination
  2. psutil polling fallback — when ETW is unavailable (no admin)
"""

import logging
import os
import threading
import time
from typing import Callable, Optional, Set

import psutil

logger = logging.getLogger(__name__)

# Type for the process event callback
# callback(app_name: str, pid: int, event_type: str)
ProcessEventCallback = Callable[[str, int, str], None]


class ProcessMonitor:
    """
    Monitors process launches and terminations on Windows.

    Uses ETW kernel tracing when running as Administrator,
    falls back to psutil polling otherwise.
    """

    def __init__(self, event_callback: ProcessEventCallback, use_etw: bool = True):
        self.event_callback = event_callback
        self.use_etw = use_etw
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._etw_monitor = None
        self._known_pids: Set[int] = set()

    def start(self) -> None:
        """Start monitoring for process events."""
        self._running = True

        if self.use_etw:
            try:
                self._start_etw()
                return
            except Exception as e:
                logger.warning("ETW unavailable (%s), falling back to polling", e)

        # Fallback: psutil-based polling
        self._start_polling()

    def stop(self) -> None:
        """Stop monitoring."""
        self._running = False

        if self._etw_monitor:
            try:
                self._etw_monitor.stop()
            except Exception:
                pass

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info("Process monitor stopped")

    def _start_etw(self) -> None:
        """Start ETW-based process monitoring (requires Administrator)."""
        import etw

        class _ETWProcessMonitor(etw.ETW):
            def __init__(inner_self, callback):
                inner_self.callback = callback
                providers = [
                    etw.ProviderInfo(
                        "Microsoft-Windows-Kernel-Process",
                        etw.GUID("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"),
                        any_keywords=0xFFFFFFFF,
                        level=4,
                    )
                ]
                super().__init__(
                    providers=providers,
                    event_callback=inner_self._on_event,
                )

            def _on_event(inner_self, event):
                try:
                    if hasattr(event, "payload") and event.payload:
                        image_name = event.payload.get("ImageName", "")
                        process_id = event.payload.get("ProcessID", 0)

                        if image_name:
                            app_name = image_name.split("\\")[-1]
                            event_type = "launched" if event.event_id == 1 else "terminated"
                            inner_self.callback(app_name, int(process_id), event_type)
                except Exception as e:
                    logger.debug("ETW event processing error: %s", e)

        self._etw_monitor = _ETWProcessMonitor(self.event_callback)
        self._thread = threading.Thread(target=self._run_etw, daemon=True)
        self._thread.start()
        logger.info("ETW process monitor started (admin mode)")

    def _run_etw(self) -> None:
        """Run ETW monitoring loop."""
        try:
            self._etw_monitor.start()
            while self._running:
                time.sleep(0.5)
        except Exception as e:
            logger.error("ETW monitor error: %s", e)
        finally:
            try:
                self._etw_monitor.stop()
            except Exception:
                pass

    def _start_polling(self) -> None:
        """Start psutil-based process polling (no admin required)."""
        # Take initial snapshot of running processes
        self._known_pids = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                self._known_pids.add(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        logger.info("Process monitor started (polling mode, no admin)")

    def _poll_loop(self) -> None:
        """Poll for new/terminated processes."""
        while self._running:
            current_pids = {}
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    current_pids[proc.info["pid"]] = proc.info["name"]
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            current_pid_set = set(current_pids.keys())

            # New processes
            for pid in current_pid_set - self._known_pids:
                name = current_pids.get(pid, "unknown")
                if name and name != "unknown":
                    try:
                        self.event_callback(name, pid, "launched")
                    except Exception as e:
                        logger.error("Callback error for launch event: %s", e)

            # Terminated processes
            for pid in self._known_pids - current_pid_set:
                try:
                    self.event_callback("unknown", pid, "terminated")
                except Exception as e:
                    logger.error("Callback error for termination event: %s", e)

            self._known_pids = current_pid_set
            time.sleep(3.0)
