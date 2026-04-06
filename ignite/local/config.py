"""Local Agent configuration."""

import os
import uuid
from dataclasses import dataclass, field


@dataclass
class LocalAgentConfig:
    """Configuration for the Local Agent."""

    # Backend API connection
    backend_url: str = os.environ.get("IGNITE_BACKEND_URL", "http://localhost:8000")
    api_key: str = os.environ.get("IGNITE_API_KEY", "")

    # Unique machine identifier (persisted across restarts)
    machine_id: str = field(default_factory=lambda: os.environ.get(
        "IGNITE_MACHINE_ID", str(uuid.uuid4())
    ))

    # Monitoring settings
    metrics_interval: float = 2.0  # seconds between during-phase snapshots
    enable_etw: bool = True  # Use ETW for process detection (requires admin)
    enable_winevent: bool = True  # Use WinEvent hooks for window detection

    # Polling fallback interval when ETW is not available
    poll_interval: float = 3.0

    @classmethod
    def from_env(cls) -> "LocalAgentConfig":
        """Create config from environment variables."""
        return cls(
            backend_url=os.environ.get("IGNITE_BACKEND_URL", "http://localhost:8000"),
            api_key=os.environ.get("IGNITE_API_KEY", ""),
            machine_id=os.environ.get("IGNITE_MACHINE_ID", str(uuid.uuid4())),
            metrics_interval=float(os.environ.get("IGNITE_METRICS_INTERVAL", "2.0")),
            enable_etw=os.environ.get("IGNITE_ENABLE_ETW", "true").lower() == "true",
        )
