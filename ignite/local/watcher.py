"""
AppWatcher — three-phase application monitoring.

Runs AFTER the Cloud Agent has deemed an app safe.
Monitors the target application on the user's actual Windows machine.

Phases:
  1. BEFORE  — baseline snapshot before the user starts using the app
  2. DURING  — continuous monitoring while the app is running
  3. AFTER   — final snapshot after the app exits
"""

import asyncio
import logging
from datetime import datetime

import psutil

from ignite.common.api_client import IgniteBackendClient
from ignite.common.metrics import MetricsCollector
from ignite.common.models import LocalAgentReport, MetricsSnapshot

logger = logging.getLogger(__name__)


class AppWatcher:
    """
    Monitors a single application through its entire lifecycle.
    Reports metrics to the backend at each phase.
    """

    def __init__(
        self,
        app_name: str,
        target_pid: int,
        backend_client: IgniteBackendClient,
        machine_id: str,
        metrics_interval: float = 2.0,
    ):
        self.app_name = app_name
        self.target_pid = target_pid
        self.backend_client = backend_client
        self.machine_id = machine_id
        self.metrics_interval = metrics_interval
        self.collector = MetricsCollector(target_pid=target_pid)

        self.before_snapshot: MetricsSnapshot | None = None
        self.after_snapshot: MetricsSnapshot | None = None
        self.during_count: int = 0

    async def run_before_check(self) -> MetricsSnapshot:
        """Collect baseline snapshot before the user starts using the app."""
        logger.info("[%s] BEFORE check — collecting baseline (pid=%d)", self.app_name, self.target_pid)

        snapshot = self.collector.collect_snapshot()
        self.before_snapshot = snapshot
        await self._report(snapshot, phase="before")

        return snapshot

    async def run_during_monitoring(self) -> None:
        """
        Continuously monitor while the target app is running.
        Sends periodic snapshots to the backend.
        Exits when the target process terminates.
        """
        logger.info("[%s] DURING monitoring started (pid=%d)", self.app_name, self.target_pid)

        while self._is_process_alive():
            try:
                snapshot = self.collector.collect_snapshot()
                self.during_count += 1
                await self._report(snapshot, phase="during")
            except Exception as e:
                logger.error("[%s] Error during monitoring: %s", self.app_name, e)

            await asyncio.sleep(self.metrics_interval)

        logger.info(
            "[%s] Process terminated. Collected %d during-snapshots.",
            self.app_name, self.during_count,
        )

    async def run_after_check(self) -> MetricsSnapshot:
        """Collect final snapshot after the target app exits."""
        logger.info("[%s] AFTER check — collecting final metrics", self.app_name)

        # Use a fresh collector without target_pid since the process is gone
        system_collector = MetricsCollector()
        snapshot = system_collector.collect_snapshot()
        self.after_snapshot = snapshot
        await self._report(snapshot, phase="after")

        # Log the diff if we have before/after
        if self.before_snapshot:
            diff = system_collector.diff(self.before_snapshot, snapshot)
            logger.info("[%s] Metrics diff: %s", self.app_name, diff)

        return snapshot

    def _is_process_alive(self) -> bool:
        """Check if the target process is still running."""
        return psutil.pid_exists(self.target_pid)

    async def _report(self, snapshot: MetricsSnapshot, phase: str) -> None:
        """Send a monitoring report to the backend."""
        report = LocalAgentReport(
            machine_id=self.machine_id,
            app_name=self.app_name,
            target_pid=self.target_pid,
            snapshot=snapshot,
            phase=phase,
            collected_at=datetime.utcnow(),
        )
        try:
            await self.backend_client.submit_local_report(report)
        except Exception as e:
            logger.warning("[%s] Failed to report to backend: %s", self.app_name, e)
