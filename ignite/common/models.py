"""Pydantic data models shared by Cloud and Local agents."""

import uuid
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class TestStatus(str, Enum):
    PENDING = "pending"
    UPLOADING = "uploading"
    RUNNING = "running"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"


class SafetyVerdict(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    DANGEROUS = "dangerous"


class NetworkConnection(BaseModel):
    remote_address: str
    remote_port: int
    status: str
    pid: int


class NetworkSnapshot(BaseModel):
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    active_connections: List[NetworkConnection] = []
    outbound_connections: List[NetworkConnection] = []


class FileChange(BaseModel):
    path: str
    change_type: str  # "created", "modified", "deleted"
    size_bytes: int = 0


class FileSystemSnapshot(BaseModel):
    directory_tree: Dict[str, int] = {}  # path -> size in bytes
    total_footprint_bytes: int = 0
    banned_directory_violations: List[str] = []
    file_changes: List[FileChange] = []


class ProcessMetrics(BaseModel):
    pid: int
    name: str
    cpu_percent: float
    memory_rss_bytes: int
    memory_vms_bytes: int
    status: str
    num_threads: int = 0


class GpuMetrics(BaseModel):
    gpu_index: int
    name: str
    utilization_percent: float
    memory_used_mb: float
    memory_total_mb: float
    temperature_c: Optional[float] = None


class CpuSnapshot(BaseModel):
    percent_overall: float
    percent_per_core: List[float] = []
    core_count: int
    frequency_mhz: Optional[float] = None


class MemorySnapshot(BaseModel):
    total_bytes: int
    available_bytes: int
    used_bytes: int
    percent: float
    # Process-specific (when monitoring a single app)
    process_rss_bytes: Optional[int] = None
    process_vms_bytes: Optional[int] = None


class MetricsSnapshot(BaseModel):
    timestamp: float
    cpu: CpuSnapshot
    memory: MemorySnapshot
    network: NetworkSnapshot
    gpu: Optional[List[GpuMetrics]] = None
    filesystem: Optional[FileSystemSnapshot] = None
    processes: List[ProcessMetrics] = []


class AppTestRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    app_name: str
    requested_by: str
    requested_at: datetime = Field(default_factory=datetime.utcnow)


class AppTestResult(BaseModel):
    test_id: str
    app_name: str
    exe_hash: str = ""
    status: TestStatus
    verdict: Optional[SafetyVerdict] = None
    before_snapshot: Optional[MetricsSnapshot] = None
    after_snapshot: Optional[MetricsSnapshot] = None
    during_snapshots: List[MetricsSnapshot] = []
    metrics_diff: Optional[Dict] = None
    network_flags: List[str] = []
    filesystem_flags: List[str] = []
    error: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class LocalAgentReport(BaseModel):
    """Sent from Local Agent to backend during app monitoring."""
    machine_id: str
    app_name: str
    target_pid: int
    snapshot: MetricsSnapshot
    phase: str  # "before", "during", "after"
    collected_at: datetime = Field(default_factory=datetime.utcnow)
