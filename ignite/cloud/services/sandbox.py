"""
SandboxManager — manages Docker container lifecycle for exe testing.

Creates isolated Windows containers, copies executables into them,
runs them with resource limits, and collects metrics.
"""

import logging
import os
import tarfile
import tempfile
from io import BytesIO
from typing import Optional

import docker
from docker.errors import ContainerError, DockerException, NotFound

from ignite.common.constants import SANDBOX_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)

SANDBOX_IMAGE = os.environ.get("IGNITE_SANDBOX_IMAGE", "ignite-sandbox:latest")


class SandboxManager:
    """Manages the lifecycle of Docker sandbox containers for exe testing."""

    def __init__(self):
        self.client = docker.from_env()

    def create_sandbox(self, test_id: str) -> str:
        """
        Create an isolated Windows container for testing.
        Returns the container ID.
        """
        container_name = f"ignite-sandbox-{test_id[:8]}"

        try:
            container = self.client.containers.create(
                image=SANDBOX_IMAGE,
                name=container_name,
                detach=True,
                # Resource limits
                mem_limit="2g",
                cpu_quota=100000,  # 1 CPU worth
                # Keep the container running so we can exec into it
                command="cmd /k",
                stdin_open=True,
                tty=True,
            )
            container.start()
            logger.info("Created sandbox container %s for test %s", container.id[:12], test_id)
            return container.id

        except DockerException as e:
            logger.error("Failed to create sandbox: %s", e)
            raise

    def copy_exe_to_sandbox(self, container_id: str, exe_path: str) -> str:
        """
        Copy an .exe file into the sandbox container.
        Returns the path inside the container.
        """
        container = self.client.containers.get(container_id)
        exe_filename = os.path.basename(exe_path)
        dest_path = f"C:\\sandbox\\{exe_filename}"

        # Create a tar archive containing the exe
        tar_stream = BytesIO()
        with tarfile.open(fileobj=tar_stream, mode="w") as tar:
            tar.add(exe_path, arcname=exe_filename)
        tar_stream.seek(0)

        container.put_archive("C:\\sandbox", tar_stream)
        logger.info("Copied %s into sandbox container %s", exe_filename, container_id[:12])
        return dest_path

    def exec_in_sandbox(
        self, container_id: str, command: str, timeout: int = SANDBOX_TIMEOUT_SECONDS
    ) -> tuple:
        """
        Execute a command inside the sandbox container.
        Returns (exit_code, output).
        """
        container = self.client.containers.get(container_id)

        try:
            exec_result = container.exec_run(
                cmd=f"cmd /c {command}",
                demux=True,
            )
            exit_code = exec_result.exit_code
            stdout = exec_result.output[0].decode("utf-8", errors="replace") if exec_result.output[0] else ""
            stderr = exec_result.output[1].decode("utf-8", errors="replace") if exec_result.output[1] else ""
            output = stdout + stderr

            logger.info(
                "Executed in sandbox %s: exit_code=%d, output_len=%d",
                container_id[:12], exit_code, len(output),
            )
            return exit_code, output

        except ContainerError as e:
            logger.error("Container execution error: %s", e)
            return -1, str(e)

    def collect_container_stats(self, container_id: str) -> dict:
        """Collect Docker container-level stats (CPU, memory, network)."""
        container = self.client.containers.get(container_id)
        stats = container.stats(stream=False)
        return stats

    def destroy_sandbox(self, container_id: str) -> None:
        """Stop and remove a sandbox container."""
        try:
            container = self.client.containers.get(container_id)
            container.stop(timeout=10)
            container.remove(force=True)
            logger.info("Destroyed sandbox container %s", container_id[:12])
        except NotFound:
            logger.warning("Container %s already removed", container_id[:12])
        except DockerException as e:
            logger.error("Error destroying container %s: %s", container_id[:12], e)

    def cleanup_all_sandboxes(self) -> int:
        """Remove all ignite sandbox containers. Returns count removed."""
        removed = 0
        for container in self.client.containers.list(all=True):
            if container.name.startswith("ignite-sandbox-"):
                try:
                    container.stop(timeout=5)
                    container.remove(force=True)
                    removed += 1
                except DockerException:
                    continue
        return removed
