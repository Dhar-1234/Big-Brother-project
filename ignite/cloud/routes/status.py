"""Status endpoint — poll test pipeline progress."""

from fastapi import APIRouter, HTTPException, Request

router = APIRouter()


@router.get("/tests/{test_id}/status")
async def get_test_status(test_id: str, request: Request):
    """Get the current status of a test pipeline run."""
    registry = request.app.state.registry
    result = await registry.get_result(test_id)

    if not result:
        raise HTTPException(status_code=404, detail=f"Test {test_id} not found")

    return {
        "test_id": result["test_id"],
        "app_name": result["app_name"],
        "status": result["status"],
        "verdict": result.get("verdict"),
        "started_at": result.get("started_at"),
        "completed_at": result.get("completed_at"),
        "error": result.get("error"),
    }


@router.get("/tests")
async def list_tests(request: Request, page: int = 1, per_page: int = 20):
    """List all tested applications with pagination."""
    registry = request.app.state.registry
    tests = await registry.list_results(page=page, per_page=per_page)
    total = await registry.count_results()

    return {
        "tests": tests,
        "page": page,
        "per_page": per_page,
        "total": total,
    }
