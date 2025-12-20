"""
FastAPI application entry point.

This is the main HTTP API server for the security agent.
Run with: uvicorn src.api.main:app --reload
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes import router
from src.utils.database import init_database, seed_cmdb


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan handler.

    Initializes database on startup.
    """
    # Startup
    init_database()
    seed_cmdb()
    yield
    # Shutdown (nothing to do)


app = FastAPI(
    title="Security Vulnerability Agent API",
    description="""
    API for accessing normalized and consolidated vulnerability data.

    This API exposes the results of the security agent's data processing:
    - **Summaries**: Top 10 vulnerabilities per business unit
    - **Assets**: Detailed asset information with associated vulnerabilities
    - **Alerts**: Business units exceeding vulnerability thresholds
    - **DQ Metrics**: Data quality indicators

    The data is refreshed daily by the agent pipeline.
    """,
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware for browser access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routes
app.include_router(router, prefix="/api/v1", tags=["Security Agent"])


@app.get("/")
async def root():
    """Root endpoint with API info."""
    return {
        "name": "Security Vulnerability Agent API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/v1/health",
    }
