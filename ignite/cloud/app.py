"""FastAPI application entry point for the Cloud Agent."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from ignite.cloud.routes import health, results, status, upload
from ignite.cloud.services.registry import AppRegistry


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and cleanup resources."""
    registry = AppRegistry()
    await registry.initialize()
    app.state.registry = registry
    yield
    await registry.close()


app = FastAPI(
    title="Ignite Cloud Agent",
    description="Docker-based application vetting service for Windows executables",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(health.router, tags=["health"])
app.include_router(upload.router, prefix="/api/v1", tags=["tests"])
app.include_router(status.router, prefix="/api/v1", tags=["tests"])
app.include_router(results.router, prefix="/api/v1", tags=["tests"])
