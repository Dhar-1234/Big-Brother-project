"""
Local Agent — main orchestrator for Windows application monitoring.

Watches for process launches, checks if the app was cloud-tested and deemed safe,
then starts three-phase monitoring (before/during/after) for approved apps.
"""

import asyncio
import logging
import signal
import sys
from typing import Dict

from ignite.common.api_client import IgniteBackendClient
from ignite.common.models import SafetyVerdict
from ignite.common.utils import is_admin, setup_logging
from ignite.local.config import LocalAgentConfig
from ignite.local.monitor import ProcessMonitor
from ignite.local.watcher import AppWatcher

logger = logging.getLogger(__name__)


class LocalAgent:
    """
    Background agent that:
    1. Watches for process launches (ETW or psutil polling)
    2. Checks backend for cloud-tested safety verdict
    3. Starts AppWatcher for approved applications
    4. Manages concurrent watchers for multiple apps
    """

    def __init__(self, config: LocalAgentConfig):
        self.config = config
        self.backend = IgniteBackendClient(config.backend_url, config.api_key)
        self.process_monitor = ProcessMonitor(
            event_callback=self._on_process_event,
            use_etw=config.enable_etw,
        )
        self.active_watchers: Dict[int, AppWatcher] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._running = False

    def start(self) -> None:
        """Start the Local Agent (blocking)."""
        setup_logging("ignite", logging.INFO)

        logger.info("=" * 60)
        logger.info("  Ignite Local Agent")
        logger.info("  Machine ID: %s", self.config.machine_id)
        logger.info("  Backend:    %s", self.config.backend_url)
        logger.info("  Admin:      %s", is_admin())
        logger.info("  ETW:        %s", self.config.enable_etw)
        logger.info("=" * 60)

        self._running = True
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)

        # Handle graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        # Start process monitor
        self.process_monitor.start()

        try:
            self._loop.run_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        """Graceful shutdown."""
        logger.info("Shutting down Local Agent...")
        self._running = False
        self.process_monitor.stop()

        # Run cleanup in the event loop
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)

        if self._loop:
            self._loop.run_until_complete(self.backend.close())
            self._loop.close()

        logger.info("Local Agent stopped. Monitored %d apps.", len(self.active_watchers))

    def _signal_handler(self, signum, frame) -> None:
        """Handle shutdown signals."""
        logger.info("Received signal %d, shutting down...", signum)
        self.stop()
        sys.exit(0)

    def _on_process_event(self, app_name: str, pid: int, event_type: str) -> None:
        """
        Callback from ProcessMonitor when a process launches or terminates.
        Dispatches async work to the event loop.
        """
        if not self._running or not self._loop:
            return

        if event_type == "launched":
            asyncio.run_coroutine_threadsafe(
                self._handle_launch(app_name, pid), self._loop
            )
        elif event_type == "terminated":
            asyncio.run_coroutine_threadsafe(
                self._handle_termination(app_name, pid), self._loop
            )

    async def _handle_launch(self, app_name: str, pid: int) -> None:
        """Handle a new process launch."""
        # Skip system processes and our own process
        if app_name.lower() in (
            "system", "idle", "svchost.exe", "csrss.exe", "smss.exe",
            "wininit.exe", "services.exe", "lsass.exe", "conhost.exe",
            "fontdrvhost.exe", "dwm.exe",
        ):
            return

        logger.info("Process launched: %s (pid=%d)", app_name, pid)

        # Check if this app has been cloud-tested
        verdict = await self.backend.get_app_verdict(app_name)

        if verdict is None:
            logger.debug("%s has not been cloud-tested, skipping", app_name)
            return

        if verdict == SafetyVerdict.DANGEROUS:
            logger.warning(
                "%s was flagged as DANGEROUS by cloud testing! Not monitoring.",
                app_name,
            )
            return

        if verdict in (SafetyVerdict.SAFE, SafetyVerdict.SUSPICIOUS):
            logger.info(
                "%s verdict=%s — starting monitoring (pid=%d)",
                app_name, verdict.value, pid,
            )
            watcher = AppWatcher(
                app_name=app_name,
                target_pid=pid,
                backend_client=self.backend,
                machine_id=self.config.machine_id,
                metrics_interval=self.config.metrics_interval,
            )
            self.active_watchers[pid] = watcher

            # Start the monitoring lifecycle
            asyncio.create_task(self._monitor_lifecycle(watcher))

    async def _handle_termination(self, app_name: str, pid: int) -> None:
        """Handle a process termination."""
        if pid in self.active_watchers:
            watcher = self.active_watchers.pop(pid)
            logger.info(
                "Process terminated: %s (pid=%d) — running after-check",
                watcher.app_name, pid,
            )
            try:
                await watcher.run_after_check()
            except Exception as e:
                logger.error("Error in after-check for %s: %s", watcher.app_name, e)

    async def _monitor_lifecycle(self, watcher: AppWatcher) -> None:
        """Run the full before -> during -> after monitoring lifecycle."""
        try:
            await watcher.run_before_check()
            await watcher.run_during_monitoring()
            # after-check is triggered by the termination event
        except Exception as e:
            logger.error(
                "Error in monitoring lifecycle for %s: %s", watcher.app_name, e
            )
