"""Tests for the Cloud Agent upload endpoint."""

import os
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from ignite.cloud.app import app


@pytest.fixture
def client():
    """Create a test client with a mocked registry."""
    mock_registry = AsyncMock()
    mock_registry.get_by_hash = AsyncMock(return_value=None)
    mock_registry.save_result = AsyncMock()
    mock_registry.get_result = AsyncMock(return_value=None)
    mock_registry.get_full_result = AsyncMock(return_value=None)
    mock_registry.list_results = AsyncMock(return_value=[])
    mock_registry.count_results = AsyncMock(return_value=0)
    mock_registry.initialize = AsyncMock()
    mock_registry.close = AsyncMock()

    app.state.registry = mock_registry

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_health_check(client):
    """GET /health should return healthy status."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "ignite-cloud-agent"


def test_upload_rejects_non_exe(client):
    """POST /api/v1/tests/upload should reject non-.exe files."""
    response = client.post(
        "/api/v1/tests/upload",
        files={"file": ("malware.txt", b"not an exe", "application/octet-stream")},
    )
    assert response.status_code == 400
    assert "Only .exe files" in response.json()["detail"]


@patch("ignite.cloud.routes.upload.run_test_pipeline")
def test_upload_accepts_exe(mock_pipeline, client):
    """POST /api/v1/tests/upload should accept .exe files and return a test_id."""
    exe_content = b"MZ" + b"\x00" * 100  # Minimal PE header start

    response = client.post(
        "/api/v1/tests/upload",
        files={"file": ("test_app.exe", exe_content, "application/octet-stream")},
        data={"requested_by": "test-user"},
    )
    assert response.status_code == 200
    data = response.json()
    assert "test_id" in data
    assert data["app_name"] == "test_app.exe"
    assert data["status"] == "pending"
    assert data["cached"] is False


@patch("ignite.cloud.routes.upload.run_test_pipeline")
def test_upload_returns_cached_for_duplicate(mock_pipeline, client):
    """POST /api/v1/tests/upload should return cached result for duplicate hashes."""
    # Mock registry to return existing result
    app.state.registry.get_by_hash = AsyncMock(return_value={
        "test_id": "cached-id",
        "status": "completed",
        "app_name": "test_app.exe",
        "verdict": "safe",
    })

    exe_content = b"MZ" + b"\x00" * 100
    response = client.post(
        "/api/v1/tests/upload",
        files={"file": ("test_app.exe", exe_content, "application/octet-stream")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["cached"] is True
    assert data["test_id"] == "cached-id"


def test_list_tests_empty(client):
    """GET /api/v1/tests should return empty list when no tests exist."""
    response = client.get("/api/v1/tests")
    assert response.status_code == 200
    data = response.json()
    assert data["tests"] == []
    assert data["total"] == 0


def test_get_status_not_found(client):
    """GET /api/v1/tests/{test_id}/status should return 404 for unknown test_id."""
    response = client.get("/api/v1/tests/nonexistent/status")
    assert response.status_code == 404


def test_get_results_not_found(client):
    """GET /api/v1/tests/{test_id}/results should return 404 for unknown test_id."""
    response = client.get("/api/v1/tests/nonexistent/results")
    assert response.status_code == 404
