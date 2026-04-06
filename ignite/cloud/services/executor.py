"""
Test Executor — orchestrates the 3-phase sandbox test pipeline.

Phase 1 (BEFORE): Start sandbox, collect baseline metrics
Phase 2 (RUN):    Install/run .exe, collect periodic metrics
Phase 3 (AFTER):  Collect final metrics, analyze, determine verdict
"""

import asyncio
import logging
import os
import time
from datetime import datetime
from typing import List

from ignite.common.constants import (
    BANNED_DIRECTORIES,
    METRICS_COLLECTION_INTERVAL,
    SANDBOX_TIMEOUT_SECONDS,
    SUSPICIOUS_PORTS,
)
from ignite.common.metrics import MetricsCollector
from ignite.common.models import (
    AppTestResult,
    MetricsSnapshot,
    SafetyVerdict,
    TestStatus,
)
from ignite.cloud.services.sandbox import SandboxManager

logger = logging.getLogger(__name__)


async def run_test_pipeline(
    test_id: str,
    exe_path: str,
    app_name: str,
    exe_hash: str,
    registry,
) -> None:
    """
    Main test pipeline — runs in background after upload.

    1. Creates a Docker sandbox
    2. Collects before-snapshot
    3. Copies and runs the .exe
    4. Collects periodic during-snapshots
    5. Collects after-snapshot
    6. Analyzes results and determines safety verdict
    7. Saves results to registry
    8. Cleans up
    """
    sandbox = SandboxManager()
    container_id = None
    collector = MetricsCollector()

    result = AppTestResult(
        test_id=test_id,
        app_name=app_name,
        exe_hash=exe_hash,
        status=TestStatus.RUNNING,
        started_at=datetime.utcnow(),
    )

    try:
        # Update status to RUNNING
        await registry.save_result(result)

        # ── Phase 1: BEFORE ─────────────────────────────────────────────
        logger.info("[%s] Phase 1: Creating sandbox and collecting baseline", test_id)
        container_id = sandbox.create_sandbox(test_id)

        # Collect baseline metrics (system-level before the exe runs)
        before_snapshot = collector.collect_snapshot()
        before_fs = collector.collect_filesystem(watch_directories=["C:\\sandbox"])
        before_snapshot.filesystem = before_fs
        result.before_snapshot = before_snapshot

        # ── Phase 2: RUN ────────────────────────────────────────────────
        logger.info("[%s] Phase 2: Running executable in sandbox", test_id)

        # Copy .exe into sandbox
        exe_dest = sandbox.copy_exe_to_sandbox(container_id, exe_path)

        # Run the .exe in the sandbox (non-blocking — we start it, then poll)
        # Use cmd /c start to launch it, then monitor
        sandbox.exec_in_sandbox(
            container_id,
            f'start /B "" "{exe_dest}"',
            timeout=SANDBOX_TIMEOUT_SECONDS,
        )

        # Collect periodic snapshots while the exe runs
        during_snapshots: List[MetricsSnapshot] = []
        run_start = time.time()
        while time.time() - run_start < SANDBOX_TIMEOUT_SECONDS:
            await asyncio.sleep(METRICS_COLLECTION_INTERVAL)

            snapshot = collector.collect_snapshot()
            during_snapshots.append(snapshot)

            # Also grab Docker container stats
            try:
                container_stats = sandbox.collect_container_stats(container_id)
                logger.debug("[%s] Container CPU: %s", test_id, container_stats.get("cpu_stats"))
            except Exception:
                pass

            # Check if the exe process is still running inside the container
            exit_code, output = sandbox.exec_in_sandbox(
                container_id,
                f'tasklist /FI "IMAGENAME eq {os.path.basename(exe_path)}" /NH',
            )
            if os.path.basename(exe_path).lower() not in output.lower():
                logger.info("[%s] Target process exited inside sandbox", test_id)
                break

            # Safety limit: max 30 periodic snapshots
            if len(during_snapshots) >= 30:
                break

        result.during_snapshots = during_snapshots

        # ── Phase 3: AFTER ──────────────────────────────────────────────
        logger.info("[%s] Phase 3: Collecting final metrics and analyzing", test_id)
        result.status = TestStatus.ANALYZING

        after_snapshot = collector.collect_snapshot()
        after_fs = collector.collect_filesystem(watch_directories=["C:\\sandbox"])
        after_snapshot.filesystem = after_fs
        result.after_snapshot = after_snapshot

        # Compute diffs
        result.metrics_diff = collector.diff(before_snapshot, after_snapshot)

        if before_fs and after_fs:
            fs_diff = collector.diff_filesystem(before_fs, after_fs)
            result.filesystem_flags = [
                f"Banned directory write: {v}" for v in fs_diff.banned_directory_violations
            ]
            if fs_diff.file_changes:
                result.filesystem_flags.extend(
                    [f"File {c.change_type}: {c.path}" for c in fs_diff.file_changes]
                )

        # Analyze network activity
        network_flags = _analyze_network(before_snapshot, after_snapshot, during_snapshots)
        result.network_flags = network_flags

        # Determine verdict
        result.verdict = _determine_verdict(result)
        result.status = TestStatus.COMPLETED
        result.completed_at = datetime.utcnow()

        logger.info(
            "[%s] Test completed. Verdict: %s", test_id, result.verdict.value
        )

    except Exception as e:
        logger.error("[%s] Test pipeline failed: %s", test_id, e, exc_info=True)
        result.status = TestStatus.FAILED
        result.error = str(e)
        result.completed_at = datetime.utcnow()

    finally:
        # Save final result
        await registry.save_result(result)

        # Cleanup
        if container_id:
            try:
                sandbox.destroy_sandbox(container_id)
            except Exception as e:
                logger.error("[%s] Failed to destroy sandbox: %s", test_id, e)

        # Remove the staged exe file
        if os.path.exists(exe_path):
            os.remove(exe_path)


def _analyze_network(
    before: MetricsSnapshot,
    after: MetricsSnapshot,
    during: List[MetricsSnapshot],
) -> List[str]:
    """Analyze network activity for suspicious behavior."""
    flags: List[str] = []

    # Check all snapshots for suspicious outbound connections
    all_snapshots = [before, after] + during
    suspicious_endpoints = set()

    for snap in all_snapshots:
        for conn in snap.network.outbound_connections:
            if conn.remote_port in SUSPICIOUS_PORTS:
                endpoint = f"{conn.remote_address}:{conn.remote_port}"
                if endpoint not in suspicious_endpoints:
                    suspicious_endpoints.add(endpoint)
                    flags.append(
                        f"Suspicious outbound connection to {endpoint} "
                        f"(port {conn.remote_port} is commonly used by malware)"
                    )

    # Check for large data transfers
    bytes_sent = after.network.bytes_sent - before.network.bytes_sent
    if bytes_sent > 50 * 1024 * 1024:  # More than 50 MB sent
        flags.append(f"Large outbound data transfer: {bytes_sent / (1024*1024):.1f} MB sent")

    # Count unique external endpoints contacted
    external_ips = set()
    for snap in all_snapshots:
        for conn in snap.network.outbound_connections:
            external_ips.add(conn.remote_address)

    if len(external_ips) > 20:
        flags.append(f"Contacted {len(external_ips)} unique external IPs (unusually high)")

    return flags


def _determine_verdict(result: AppTestResult) -> SafetyVerdict:
    """Determine safety verdict based on all collected data."""
    danger_score = 0

    # Network flags are weighted heavily
    for flag in result.network_flags:
        if "Suspicious outbound" in flag:
            danger_score += 30
        elif "Large outbound" in flag:
            danger_score += 20
        elif "unique external IPs" in flag:
            danger_score += 15

    # Filesystem flags
    for flag in result.filesystem_flags:
        if "Banned directory" in flag:
            danger_score += 40
        elif "File created" in flag:
            danger_score += 2
        elif "File modified" in flag:
            danger_score += 5

    # Excessive resource usage
    if result.metrics_diff:
        cpu_change = result.metrics_diff.get("cpu_delta", {}).get("change", 0)
        if cpu_change > 50:
            danger_score += 10

        mem_change = result.metrics_diff.get("memory_delta", {}).get("change_bytes", 0)
        if mem_change > 500 * 1024 * 1024:  # > 500 MB increase
            danger_score += 10

    if danger_score >= 50:
        return SafetyVerdict.DANGEROUS
    elif danger_score >= 15:
        return SafetyVerdict.SUSPICIOUS
    else:
        return SafetyVerdict.SAFE
