"""
MetricsCollector — psutil-based system metrics collection.

Used identically by both the Cloud Agent (inside Docker sandbox)
and the Local Agent (on the user's Windows machine).
"""

import os
import subprocess
import time
from typing import Dict, List, Optional

import psutil

from ignite.common.constants import BANNED_DIRECTORIES, SUSPICIOUS_PORTS
from ignite.common.models import (
    CpuSnapshot,
    FileChange,
    FileSystemSnapshot,
    GpuMetrics,
    MemorySnapshot,
    MetricsSnapshot,
    NetworkConnection,
    NetworkSnapshot,
    ProcessMetrics,
)


class MetricsCollector:
    """
    Collects system and process-level metrics using psutil.

    Args:
        target_pid: If set, collects process-specific metrics for this PID.
                    If None, collects system-wide metrics only.
    """

    def __init__(self, target_pid: Optional[int] = None):
        self.target_pid = target_pid

    def collect_snapshot(self) -> MetricsSnapshot:
        """Collect a point-in-time snapshot of all metrics."""
        return MetricsSnapshot(
            timestamp=time.time(),
            cpu=self._collect_cpu(),
            memory=self._collect_memory(),
            network=self._collect_network(),
            gpu=self._collect_gpu(),
            filesystem=None,  # filesystem collected separately via collect_filesystem()
            processes=self._collect_processes(),
        )

    def collect_filesystem(self, watch_directories: Optional[List[str]] = None) -> FileSystemSnapshot:
        """
        Collect filesystem snapshot for specific directories.
        Checks for banned directory writes.
        """
        directory_tree: Dict[str, int] = {}
        total_size = 0
        violations: List[str] = []

        dirs_to_scan = watch_directories or []
        for dir_path in dirs_to_scan:
            if not os.path.isdir(dir_path):
                continue
            for root, _dirs, files in os.walk(dir_path):
                for f in files:
                    full_path = os.path.join(root, f)
                    try:
                        size = os.path.getsize(full_path)
                        directory_tree[full_path] = size
                        total_size += size
                    except OSError:
                        continue

        # Check banned directories for any recent modifications
        for banned_dir in BANNED_DIRECTORIES:
            if os.path.isdir(banned_dir):
                try:
                    for root, _dirs, files in os.walk(banned_dir):
                        for f in files:
                            full_path = os.path.join(root, f)
                            try:
                                stat = os.stat(full_path)
                                # Flag files modified in the last 60 seconds
                                if time.time() - stat.st_mtime < 60:
                                    violations.append(full_path)
                            except OSError:
                                continue
                        break  # Only check top-level of banned dirs for performance
                except PermissionError:
                    continue

        return FileSystemSnapshot(
            directory_tree=directory_tree,
            total_footprint_bytes=total_size,
            banned_directory_violations=violations,
        )

    def diff_filesystem(
        self, before: FileSystemSnapshot, after: FileSystemSnapshot
    ) -> FileSystemSnapshot:
        """Compute filesystem changes between two snapshots."""
        changes: List[FileChange] = []
        before_files = set(before.directory_tree.keys())
        after_files = set(after.directory_tree.keys())

        for path in after_files - before_files:
            changes.append(FileChange(path=path, change_type="created", size_bytes=after.directory_tree[path]))

        for path in before_files - after_files:
            changes.append(FileChange(path=path, change_type="deleted", size_bytes=before.directory_tree[path]))

        for path in before_files & after_files:
            if before.directory_tree[path] != after.directory_tree[path]:
                changes.append(
                    FileChange(path=path, change_type="modified", size_bytes=after.directory_tree[path])
                )

        return FileSystemSnapshot(
            directory_tree=after.directory_tree,
            total_footprint_bytes=after.total_footprint_bytes,
            banned_directory_violations=after.banned_directory_violations,
            file_changes=changes,
        )

    def diff(self, before: MetricsSnapshot, after: MetricsSnapshot) -> Dict:
        """Compute meaningful deltas between two full snapshots."""
        return {
            "duration_seconds": after.timestamp - before.timestamp,
            "cpu_delta": {
                "before_percent": before.cpu.percent_overall,
                "after_percent": after.cpu.percent_overall,
                "change": after.cpu.percent_overall - before.cpu.percent_overall,
            },
            "memory_delta": {
                "before_used_bytes": before.memory.used_bytes,
                "after_used_bytes": after.memory.used_bytes,
                "change_bytes": after.memory.used_bytes - before.memory.used_bytes,
                "before_percent": before.memory.percent,
                "after_percent": after.memory.percent,
            },
            "network_delta": {
                "bytes_sent": after.network.bytes_sent - before.network.bytes_sent,
                "bytes_recv": after.network.bytes_recv - before.network.bytes_recv,
                "packets_sent": after.network.packets_sent - before.network.packets_sent,
                "packets_recv": after.network.packets_recv - before.network.packets_recv,
                "new_outbound_connections": len(after.network.outbound_connections),
            },
            "process_count_delta": {
                "before": len(before.processes),
                "after": len(after.processes),
                "change": len(after.processes) - len(before.processes),
            },
        }

    # ── Private collection methods ──────────────────────────────────────────

    def _collect_cpu(self) -> CpuSnapshot:
        percent_overall = psutil.cpu_percent(interval=0.5)
        per_core = psutil.cpu_percent(interval=0, percpu=True)
        freq = psutil.cpu_freq()

        return CpuSnapshot(
            percent_overall=percent_overall,
            percent_per_core=per_core,
            core_count=psutil.cpu_count(logical=True) or 1,
            frequency_mhz=freq.current if freq else None,
        )

    def _collect_memory(self) -> MemorySnapshot:
        vm = psutil.virtual_memory()
        snapshot = MemorySnapshot(
            total_bytes=vm.total,
            available_bytes=vm.available,
            used_bytes=vm.used,
            percent=vm.percent,
        )

        if self.target_pid:
            try:
                proc = psutil.Process(self.target_pid)
                mem_info = proc.memory_info()
                snapshot.process_rss_bytes = mem_info.rss
                snapshot.process_vms_bytes = mem_info.vms
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return snapshot

    def _collect_network(self) -> NetworkSnapshot:
        counters = psutil.net_io_counters()
        connections: List[NetworkConnection] = []
        outbound: List[NetworkConnection] = []

        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.raddr:
                    nc = NetworkConnection(
                        remote_address=conn.raddr.ip,
                        remote_port=conn.raddr.port,
                        status=conn.status,
                        pid=conn.pid or 0,
                    )
                    connections.append(nc)

                    # Flag as outbound if not loopback
                    if not conn.raddr.ip.startswith("127.") and conn.raddr.ip != "::1":
                        outbound.append(nc)
        except (psutil.AccessDenied, PermissionError):
            pass

        return NetworkSnapshot(
            bytes_sent=counters.bytes_sent,
            bytes_recv=counters.bytes_recv,
            packets_sent=counters.packets_sent,
            packets_recv=counters.packets_recv,
            active_connections=connections,
            outbound_connections=outbound,
        )

    def _collect_gpu(self) -> Optional[List[GpuMetrics]]:
        """Collect GPU metrics via nvidia-smi on Windows."""
        try:
            import pynvml

            pynvml.nvmlInit()
            device_count = pynvml.nvmlDeviceGetCount()
            gpus: List[GpuMetrics] = []

            for i in range(device_count):
                handle = pynvml.nvmlDeviceGetHandleByIndex(i)
                name = pynvml.nvmlDeviceGetName(handle)
                if isinstance(name, bytes):
                    name = name.decode("utf-8")
                util = pynvml.nvmlDeviceGetUtilizationRates(handle)
                mem_info = pynvml.nvmlDeviceGetMemoryInfo(handle)

                temp = None
                try:
                    temp = pynvml.nvmlDeviceGetTemperature(handle, pynvml.NVML_TEMPERATURE_GPU)
                except Exception:
                    pass

                gpus.append(
                    GpuMetrics(
                        gpu_index=i,
                        name=name,
                        utilization_percent=float(util.gpu),
                        memory_used_mb=mem_info.used / (1024 * 1024),
                        memory_total_mb=mem_info.total / (1024 * 1024),
                        temperature_c=float(temp) if temp is not None else None,
                    )
                )

            pynvml.nvmlShutdown()
            return gpus if gpus else None

        except ImportError:
            pass
        except Exception:
            pass

        # Fallback: try nvidia-smi CLI
        try:
            result = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=0x08000000,  # CREATE_NO_WINDOW on Windows
            )
            if result.returncode == 0 and result.stdout.strip():
                gpus = []
                for line in result.stdout.strip().split("\n"):
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 6:
                        gpus.append(
                            GpuMetrics(
                                gpu_index=int(parts[0]),
                                name=parts[1],
                                utilization_percent=float(parts[2]),
                                memory_used_mb=float(parts[3]),
                                memory_total_mb=float(parts[4]),
                                temperature_c=float(parts[5]) if parts[5] != "N/A" else None,
                            )
                        )
                return gpus if gpus else None
        except Exception:
            pass

        return None

    def _collect_processes(self) -> List[ProcessMetrics]:
        """Collect active process info. If target_pid is set, focus on that process tree."""
        processes: List[ProcessMetrics] = []

        if self.target_pid:
            # Collect target process and its children
            try:
                target = psutil.Process(self.target_pid)
                children = target.children(recursive=True)
                for proc in [target] + children:
                    try:
                        with proc.oneshot():
                            processes.append(
                                ProcessMetrics(
                                    pid=proc.pid,
                                    name=proc.name(),
                                    cpu_percent=proc.cpu_percent(),
                                    memory_rss_bytes=proc.memory_info().rss,
                                    memory_vms_bytes=proc.memory_info().vms,
                                    status=proc.status(),
                                    num_threads=proc.num_threads(),
                                )
                            )
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        else:
            # System-wide: top processes by CPU usage
            for proc in psutil.process_iter(
                ["pid", "name", "cpu_percent", "memory_info", "status", "num_threads"]
            ):
                try:
                    info = proc.info
                    mem = info.get("memory_info")
                    processes.append(
                        ProcessMetrics(
                            pid=info["pid"],
                            name=info["name"] or "unknown",
                            cpu_percent=info.get("cpu_percent", 0.0) or 0.0,
                            memory_rss_bytes=mem.rss if mem else 0,
                            memory_vms_bytes=mem.vms if mem else 0,
                            status=info.get("status", "unknown") or "unknown",
                            num_threads=info.get("num_threads", 0) or 0,
                        )
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        return processes
