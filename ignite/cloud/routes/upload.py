"""Upload endpoint — accepts .exe files and starts the test pipeline."""

import os
import uuid
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, UploadFile

from ignite.common.constants import MAX_EXE_SIZE_BYTES, STAGING_DIR
from ignite.common.models import AppTestResult, TestStatus
from ignite.common.utils import compute_file_hash, ensure_directory
from ignite.cloud.services.executor import run_test_pipeline

router = APIRouter()


@router.post("/tests/upload")
async def upload_exe(
    file: UploadFile,
    requested_by: str = "anonymous",
    background_tasks: BackgroundTasks = None,
    request: Request = None,
):
    """
    Upload a .exe file to be tested in the Docker sandbox.
    Returns a test_id to poll for status/results.
    """
    # Validate file extension
    if not file.filename or not file.filename.lower().endswith(".exe"):
        raise HTTPException(status_code=400, detail="Only .exe files are accepted")

    # Read and validate file size
    contents = await file.read()
    if len(contents) > MAX_EXE_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File too large. Max size is {MAX_EXE_SIZE_BYTES // (1024*1024)} MB",
        )

    # Generate test ID and save file
    test_id = str(uuid.uuid4())
    staging_dir = ensure_directory(STAGING_DIR)
    exe_path = os.path.join(str(staging_dir), f"{test_id}.exe")

    with open(exe_path, "wb") as f:
        f.write(contents)

    # Compute hash for deduplication
    exe_hash = compute_file_hash(exe_path)

    # Check if already tested
    registry = request.app.state.registry
    existing = await registry.get_by_hash(exe_hash)
    if existing:
        os.remove(exe_path)
        return {
            "test_id": existing["test_id"],
            "status": existing["status"],
            "message": "This executable was already tested. Returning cached result.",
            "cached": True,
        }

    # Create initial result record
    result = AppTestResult(
        test_id=test_id,
        app_name=file.filename,
        exe_hash=exe_hash,
        status=TestStatus.PENDING,
        started_at=datetime.utcnow(),
    )
    await registry.save_result(result)

    # Start the test pipeline in the background
    background_tasks.add_task(run_test_pipeline, test_id, exe_path, file.filename, exe_hash, registry)

    return {
        "test_id": test_id,
        "app_name": file.filename,
        "status": TestStatus.PENDING,
        "message": "Test pipeline started. Poll /tests/{test_id}/status for updates.",
        "cached": False,
    }


@router.post("/tests/request")
async def request_test(app_name: str, requested_by: str = "anonymous"):
    """Client requests a specific application to be tested."""
    return {
        "message": f"Request received to test '{app_name}'. Please upload the .exe via /tests/upload.",
        "app_name": app_name,
        "requested_by": requested_by,
    }
