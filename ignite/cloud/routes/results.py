"""Results endpoint — retrieve full test results with metrics."""

from fastapi import APIRouter, HTTPException, Request

router = APIRouter()


@router.get("/tests/{test_id}/results")
async def get_test_results(test_id: str, request: Request):
    """Get the full results of a completed test, including metrics snapshots."""
    registry = request.app.state.registry
    result = await registry.get_full_result(test_id)

    if not result:
        raise HTTPException(status_code=404, detail=f"Test {test_id} not found")

    return result
