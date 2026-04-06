"""HTTP client for communicating with the Ignite backend."""

import logging
from typing import Optional

import httpx

from ignite.common.models import AppTestResult, LocalAgentReport, SafetyVerdict

logger = logging.getLogger(__name__)


class IgniteBackendClient:
    """
    Async HTTP client used by both Cloud and Local agents
    to communicate with the Ignite backend API.
    """

    def __init__(self, backend_url: str, api_key: str):
        self.backend_url = backend_url.rstrip("/")
        self.api_key = api_key
        self._client = httpx.AsyncClient(
            base_url=self.backend_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=30.0,
        )

    async def submit_cloud_result(self, result: AppTestResult) -> None:
        """Submit a Cloud Agent test result to the backend."""
        try:
            resp = await self._client.post(
                "/api/v1/results",
                json=result.model_dump(mode="json"),
            )
            resp.raise_for_status()
            logger.info("Submitted cloud result for test_id=%s", result.test_id)
        except httpx.HTTPError as e:
            logger.error("Failed to submit cloud result: %s", e)
            raise

    async def submit_local_report(self, report: LocalAgentReport) -> None:
        """Submit a Local Agent monitoring report to the backend."""
        try:
            resp = await self._client.post(
                "/api/v1/reports",
                json=report.model_dump(mode="json"),
            )
            resp.raise_for_status()
            logger.debug(
                "Submitted local report for %s (phase=%s)", report.app_name, report.phase
            )
        except httpx.HTTPError as e:
            logger.error("Failed to submit local report: %s", e)
            raise

    async def get_app_verdict(self, app_name: str) -> Optional[SafetyVerdict]:
        """Query the backend for the safety verdict of an application."""
        try:
            resp = await self._client.get(
                "/api/v1/verdicts",
                params={"app_name": app_name},
            )
            resp.raise_for_status()
            data = resp.json()
            verdict_str = data.get("verdict")
            if verdict_str:
                return SafetyVerdict(verdict_str)
            return None
        except httpx.HTTPError as e:
            logger.error("Failed to get verdict for %s: %s", app_name, e)
            return None

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()
