"""
FastAPI application entry point.

This module creates and configures the FastAPI app with all routes,
middleware, and dependencies.
"""

from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import structlog

from agent import SecurityAgent
from models.common import DataQualityMetrics

# Configure structured logging
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer()
    ],
    wrapper_class=structlog.stdlib.BoundLogger,
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
)

logger = structlog.get_logger()

# Global agent instance
agent: SecurityAgent | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - initialize agent on startup."""
    global agent
    logger.info("application_startup")

    # Initialize and run agent
    agent = SecurityAgent()
    try:
        await agent.run()
        logger.info(
            "agent_initialized",
            assets=len(agent.assets),
            vulnerabilities=len(agent.vulnerabilities),
        )
    except Exception as e:
        logger.error("agent_initialization_failed", error=str(e))
        # Continue anyway - endpoints will return empty data

    yield

    logger.info("application_shutdown")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="Security Agent API",
        description="AI-powered vulnerability and asset data service",
        version="1.0.0",
        lifespan=lifespan,
    )

    # CORS middleware for dashboard access
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register routes
    register_routes(app)

    return app


# Response models
class HealthResponse(BaseModel):
    status: str
    timestamp: datetime
    agent_ready: bool
    assets_loaded: int
    vulnerabilities_loaded: int


class VulnSummaryResponse(BaseModel):
    cve: str
    severity: int
    severity_label: str
    cvss: float | None
    asset_fqdn: str
    business_unit: str | None
    first_seen: datetime
    days_open: int


class BusinessUnitSummaryResponse(BaseModel):
    business_unit: str
    total_assets: int
    total_open_vulns: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    top_vulnerabilities: list[VulnSummaryResponse]


class SummaryResponse(BaseModel):
    generated_at: datetime
    total_business_units: int
    total_open_vulnerabilities: int
    total_critical: int
    summaries: dict[str, BusinessUnitSummaryResponse]


class AssetResponse(BaseModel):
    asset_id: str
    fqdn: str
    ip_address: str
    business_unit: str | None
    owner_email: str | None
    os: str | None
    is_active: bool
    age_days: int
    criticality_score: float
    sources: list[str]
    open_vulnerability_count: int = 0


class AssetDetailResponse(AssetResponse):
    vulnerabilities: list[VulnSummaryResponse]


class AlertResponse(BaseModel):
    business_unit: str
    alert_type: str
    message: str
    severity: str
    value: int
    threshold: int


class DQMetricsResponse(BaseModel):
    computed_at: datetime
    total_assets: int
    active_assets: int
    pct_assets_missing_owner: float
    pct_assets_missing_bu: float
    total_vulnerabilities: int
    open_vulnerabilities: int
    critical_open: int
    high_open: int
    total_merges: int
    pct_high_confidence: float
    issues_by_type: dict[str, int]


class TraceStepResponse(BaseModel):
    step_name: str
    tool_name: str
    status: str
    duration_ms: float | None
    reasoning: str | None


class PipelineRunResponse(BaseModel):
    run_id: str
    started_at: datetime
    completed_at: datetime | None
    status: str
    assets_processed: int
    vulnerabilities_processed: int
    merges_performed: int
    traces: list[TraceStepResponse]


class TriggerRunResponse(BaseModel):
    message: str
    run_id: str
    status: str


def register_routes(app: FastAPI):
    """Register all API routes."""

    @app.get("/health", response_model=HealthResponse)
    async def health_check():
        """Health check endpoint."""
        return HealthResponse(
            status="healthy",
            timestamp=datetime.utcnow(),
            agent_ready=agent is not None and len(agent.assets) > 0,
            assets_loaded=len(agent.assets) if agent else 0,
            vulnerabilities_loaded=len(agent.vulnerabilities) if agent else 0,
        )

    @app.get("/api/v1/summary", response_model=SummaryResponse)
    async def get_summary():
        """
        Get vulnerability summary across all business units.

        Returns the Top 10 unresolved vulnerabilities per BU,
        sorted by severity, recency, and asset criticality.
        """
        if not agent or not agent.summaries:
            raise HTTPException(status_code=503, detail="Agent not ready")

        # Convert summaries to response format
        summaries_response = {}
        total_open = 0
        total_critical = 0

        for bu, summary in agent.summaries.items():
            total_open += summary.total_open_vulns
            total_critical += summary.critical_count

            vulns = [
                VulnSummaryResponse(
                    cve=v.cve,
                    severity=v.severity,
                    severity_label=v.severity_label,
                    cvss=v.cvss,
                    asset_fqdn=v.asset_fqdn,
                    business_unit=v.business_unit,
                    first_seen=v.first_seen,
                    days_open=v.days_open,
                )
                for v in summary.top_vulnerabilities
            ]

            summaries_response[bu] = BusinessUnitSummaryResponse(
                business_unit=bu,
                total_assets=summary.total_assets,
                total_open_vulns=summary.total_open_vulns,
                critical_count=summary.critical_count,
                high_count=summary.high_count,
                medium_count=summary.medium_count,
                low_count=summary.low_count,
                top_vulnerabilities=vulns,
            )

        return SummaryResponse(
            generated_at=datetime.utcnow(),
            total_business_units=len(summaries_response),
            total_open_vulnerabilities=total_open,
            total_critical=total_critical,
            summaries=summaries_response,
        )

    @app.get("/api/v1/summary/{business_unit}", response_model=BusinessUnitSummaryResponse)
    async def get_bu_summary(business_unit: str):
        """Get vulnerability summary for a specific business unit."""
        if not agent or not agent.summaries:
            raise HTTPException(status_code=503, detail="Agent not ready")

        bu_upper = business_unit.upper()
        if bu_upper not in agent.summaries:
            raise HTTPException(
                status_code=404,
                detail=f"Business unit '{business_unit}' not found"
            )

        summary = agent.summaries[bu_upper]
        vulns = [
            VulnSummaryResponse(
                cve=v.cve,
                severity=v.severity,
                severity_label=v.severity_label,
                cvss=v.cvss,
                asset_fqdn=v.asset_fqdn,
                business_unit=v.business_unit,
                first_seen=v.first_seen,
                days_open=v.days_open,
            )
            for v in summary.top_vulnerabilities
        ]

        return BusinessUnitSummaryResponse(
            business_unit=bu_upper,
            total_assets=summary.total_assets,
            total_open_vulns=summary.total_open_vulns,
            critical_count=summary.critical_count,
            high_count=summary.high_count,
            medium_count=summary.medium_count,
            low_count=summary.low_count,
            top_vulnerabilities=vulns,
        )

    @app.get("/api/v1/assets", response_model=list[AssetResponse])
    async def list_assets(
        business_unit: str | None = Query(None, description="Filter by BU"),
        active_only: bool = Query(False, description="Only active assets"),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        """List all assets with optional filtering."""
        if not agent:
            raise HTTPException(status_code=503, detail="Agent not ready")

        assets = agent.assets

        # Apply filters
        if business_unit:
            assets = [a for a in assets if a.business_unit and
                     a.business_unit.upper() == business_unit.upper()]

        if active_only:
            assets = [a for a in assets if a.is_active]

        # Count vulnerabilities per asset
        vuln_counts = {}
        for v in agent.vulnerabilities:
            if v.status.value == "open":
                vuln_counts[v.asset_id] = vuln_counts.get(v.asset_id, 0) + 1

        # Paginate
        paginated = assets[offset:offset + limit]

        return [
            AssetResponse(
                asset_id=str(a.asset_id),
                fqdn=a.fqdn,
                ip_address=a.ip_address,
                business_unit=a.business_unit,
                owner_email=a.owner_email,
                os=a.os,
                is_active=a.is_active,
                age_days=a.age_days,
                criticality_score=a.criticality_score,
                sources=a.sources,
                open_vulnerability_count=vuln_counts.get(a.asset_id, 0),
            )
            for a in paginated
        ]

    @app.get("/api/v1/assets/{asset_id}", response_model=AssetDetailResponse)
    async def get_asset(asset_id: str):
        """Get asset details with its vulnerabilities."""
        if not agent:
            raise HTTPException(status_code=503, detail="Agent not ready")

        try:
            uid = UUID(asset_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid asset ID format")

        asset = agent.get_asset(uid)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")

        vulns = agent.get_asset_vulnerabilities(uid)
        open_vulns = [v for v in vulns if v.status.value == "open"]

        vuln_responses = [
            VulnSummaryResponse(
                cve=v.cve,
                severity=v.severity,
                severity_label=v.severity_label,
                cvss=v.cvss,
                asset_fqdn=asset.fqdn,
                business_unit=asset.business_unit,
                first_seen=v.first_seen,
                days_open=(datetime.utcnow() - v.first_seen).days,
            )
            for v in sorted(open_vulns, key=lambda x: -x.severity)
        ]

        return AssetDetailResponse(
            asset_id=str(asset.asset_id),
            fqdn=asset.fqdn,
            ip_address=asset.ip_address,
            business_unit=asset.business_unit,
            owner_email=asset.owner_email,
            os=asset.os,
            is_active=asset.is_active,
            age_days=asset.age_days,
            criticality_score=asset.criticality_score,
            sources=asset.sources,
            open_vulnerability_count=len(open_vulns),
            vulnerabilities=vuln_responses,
        )

    @app.get("/api/v1/vulnerabilities")
    async def list_vulnerabilities(
        status: str | None = Query(None, description="Filter by status (open/resolved)"),
        severity: int | None = Query(None, ge=1, le=5, description="Filter by severity"),
        cve: str | None = Query(None, description="Filter by CVE"),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        """List all vulnerabilities with optional filtering."""
        if not agent:
            raise HTTPException(status_code=503, detail="Agent not ready")

        vulns = agent.vulnerabilities

        # Apply filters
        if status:
            vulns = [v for v in vulns if v.status.value == status.lower()]

        if severity:
            vulns = [v for v in vulns if v.severity == severity]

        if cve:
            vulns = [v for v in vulns if cve.upper() in v.cve.upper()]

        # Build asset lookup
        asset_by_id = {a.asset_id: a for a in agent.assets}

        # Paginate
        paginated = vulns[offset:offset + limit]

        return [
            {
                "vuln_id": str(v.vuln_id),
                "asset_id": str(v.asset_id),
                "asset_fqdn": asset_by_id.get(v.asset_id, {}).fqdn if asset_by_id.get(v.asset_id) else "unknown",
                "cve": v.cve,
                "severity": v.severity,
                "severity_label": v.severity_label,
                "cvss": v.cvss,
                "vpr": v.vpr,
                "status": v.status.value,
                "first_seen": v.first_seen.isoformat(),
                "last_seen": v.last_seen.isoformat(),
                "confidence": v.confidence,
                "sources": v.sources,
            }
            for v in paginated
        ]

    @app.get("/api/v1/alerts", response_model=list[AlertResponse])
    async def get_alerts(
        critical_threshold: int = Query(5, description="Alert if critical vulns exceed this"),
        high_threshold: int = Query(20, description="Alert if high vulns exceed this"),
    ):
        """
        Get alerts for business units exceeding vulnerability thresholds.

        Default thresholds are set low for demo purposes.
        Production would use higher values (e.g., 100 critical).
        """
        if not agent or not agent.summaries:
            raise HTTPException(status_code=503, detail="Agent not ready")

        alerts = []

        for bu, summary in agent.summaries.items():
            if summary.critical_count >= critical_threshold:
                alerts.append(AlertResponse(
                    business_unit=bu,
                    alert_type="critical_threshold_exceeded",
                    message=f"{bu} has {summary.critical_count} critical vulnerabilities",
                    severity="critical",
                    value=summary.critical_count,
                    threshold=critical_threshold,
                ))

            if summary.high_count >= high_threshold:
                alerts.append(AlertResponse(
                    business_unit=bu,
                    alert_type="high_threshold_exceeded",
                    message=f"{bu} has {summary.high_count} high-severity vulnerabilities",
                    severity="high",
                    value=summary.high_count,
                    threshold=high_threshold,
                ))

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        alerts.sort(key=lambda a: severity_order.get(a.severity, 99))

        return alerts

    @app.get("/api/v1/dq-metrics", response_model=DQMetricsResponse)
    async def get_dq_metrics():
        """Get data quality metrics."""
        if not agent or not agent.metrics:
            raise HTTPException(status_code=503, detail="Agent not ready")

        m = agent.metrics
        return DQMetricsResponse(
            computed_at=m.computed_at,
            total_assets=m.total_assets,
            active_assets=m.active_assets,
            pct_assets_missing_owner=m.pct_assets_missing_owner,
            pct_assets_missing_bu=(m.assets_missing_business_unit / m.total_assets * 100)
                if m.total_assets > 0 else 0,
            total_vulnerabilities=m.total_vulnerabilities,
            open_vulnerabilities=m.open_vulnerabilities,
            critical_open=m.critical_open,
            high_open=m.high_open,
            total_merges=m.total_merges,
            pct_high_confidence=m.pct_high_confidence,
            issues_by_type=m.issues_by_type,
        )

    @app.get("/api/v1/traces/{run_id}", response_model=PipelineRunResponse)
    async def get_pipeline_trace(run_id: str):
        """Get execution trace for a pipeline run."""
        if not agent or not agent.current_run:
            raise HTTPException(status_code=503, detail="Agent not ready")

        run = agent.current_run
        if str(run.run_id) != run_id:
            raise HTTPException(status_code=404, detail="Run not found")

        traces = [
            TraceStepResponse(
                step_name=t.step_name,
                tool_name=t.tool_name,
                status=t.status.value,
                duration_ms=t.duration_seconds * 1000 if t.duration_seconds else None,
                reasoning=t.reasoning,
            )
            for t in run.traces
        ]

        return PipelineRunResponse(
            run_id=str(run.run_id),
            started_at=run.started_at,
            completed_at=run.completed_at,
            status=run.status.value,
            assets_processed=run.assets_processed,
            vulnerabilities_processed=run.vulnerabilities_processed,
            merges_performed=run.merges_performed,
            traces=traces,
        )

    @app.post("/api/v1/run", response_model=TriggerRunResponse)
    async def trigger_run():
        """Trigger a new pipeline run."""
        global agent

        if not agent:
            agent = SecurityAgent()

        try:
            run = await agent.run(force_rerun=True)
            return TriggerRunResponse(
                message="Pipeline executed successfully",
                run_id=str(run.run_id),
                status=run.status.value,
            )
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))


# Create app instance
app = create_app()
