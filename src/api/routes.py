"""
FastAPI routes for the security agent API.

Endpoints:
- GET /summary - All BU summaries
- GET /summary/{business_unit} - Top 10 vulns for specific BU
- GET /assets/{asset_id} - Asset details with open vulns
- GET /alerts - BUs with critical vuln thresholds exceeded
- GET /dq-metrics - Data quality metrics
- GET /health - Health check
"""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import text

from src.utils.database import get_engine, from_json


router = APIRouter()


# =============================================================================
# Response models
# =============================================================================

class HealthResponse(BaseModel):
    status: str
    timestamp: str
    version: str = "1.0.0"


class VulnSummaryItem(BaseModel):
    id: str
    cve_id: str
    severity: int
    severity_label: str
    cvss_score: Optional[float] = None
    asset_fqdn: str
    asset_owner: Optional[str] = None
    first_seen: str
    confidence: Optional[float] = None


class BUSummaryResponse(BaseModel):
    date: str
    business_unit: str
    vulnerabilities: list[dict]
    total_open_vulns: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int


class AllSummariesResponse(BaseModel):
    date: str
    summaries: dict[str, BUSummaryResponse]
    totals: dict


class AssetResponse(BaseModel):
    id: str
    fqdn: str
    ip_address: Optional[str] = None
    business_unit: Optional[str] = None
    owner_email: Optional[str] = None
    operating_system: Optional[str] = None
    is_active: bool
    criticality_score: float
    open_vulnerabilities: list[dict]


class AlertResponse(BaseModel):
    business_unit: str
    critical_count: int
    high_count: int
    total_open: int
    threshold_exceeded: bool
    alert_type: str


class DQMetricsResponse(BaseModel):
    total_assets: int
    total_vulnerabilities: int
    missing_owner_percent: float
    missing_business_unit_percent: float
    low_confidence_merge_count: int
    issues_by_type: dict[str, int]
    generated_at: str


# =============================================================================
# Endpoints
# =============================================================================

@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    return HealthResponse(
        status="healthy",
        timestamp=datetime.utcnow().isoformat() + "Z",
    )


@router.get("/summary", response_model=AllSummariesResponse)
async def get_all_summaries(
    date: Optional[str] = Query(None, description="Date in YYYY-MM-DD format")
):
    """
    Get vulnerability summaries for all business units.

    Returns Top 10 unresolved vulnerabilities per BU, sorted by
    severity, recency, and asset criticality.
    """
    engine = get_engine()

    # Get latest date if not specified
    if not date:
        with engine.connect() as conn:
            result = conn.execute(text("SELECT MAX(date) FROM daily_summaries"))
            row = result.fetchone()
            date = row[0] if row and row[0] else datetime.utcnow().strftime("%Y-%m-%d")

    with engine.connect() as conn:
        result = conn.execute(
            text("SELECT * FROM daily_summaries WHERE date = :date"),
            {"date": date}
        )
        rows = result.fetchall()
        columns = result.keys()

    if not rows:
        raise HTTPException(status_code=404, detail=f"No summaries found for date {date}")

    summaries = {}
    for row in rows:
        data = dict(zip(columns, row))
        bu = data["business_unit"]
        summaries[bu] = BUSummaryResponse(
            date=data["date"],
            business_unit=bu,
            vulnerabilities=from_json(data["vulnerabilities"]) or [],
            total_open_vulns=data["total_open_vulns"],
            critical_count=data["critical_count"],
            high_count=data["high_count"],
            medium_count=data["medium_count"],
            low_count=data["low_count"],
        )

    # Calculate totals
    totals = {
        "total_open_vulns": sum(s.total_open_vulns for s in summaries.values()),
        "total_critical": sum(s.critical_count for s in summaries.values()),
        "total_high": sum(s.high_count for s in summaries.values()),
        "total_medium": sum(s.medium_count for s in summaries.values()),
        "total_low": sum(s.low_count for s in summaries.values()),
        "business_units": list(summaries.keys()),
    }

    return AllSummariesResponse(
        date=date,
        summaries={k: v.model_dump() for k, v in summaries.items()},
        totals=totals,
    )


@router.get("/summary/{business_unit}", response_model=BUSummaryResponse)
async def get_bu_summary(
    business_unit: str,
    date: Optional[str] = Query(None, description="Date in YYYY-MM-DD format")
):
    """
    Get vulnerability summary for a specific business unit.

    Returns Top 10 unresolved vulnerabilities for the BU.
    """
    engine = get_engine()

    # Get latest date if not specified
    if not date:
        with engine.connect() as conn:
            result = conn.execute(text("SELECT MAX(date) FROM daily_summaries"))
            row = result.fetchone()
            date = row[0] if row and row[0] else datetime.utcnow().strftime("%Y-%m-%d")

    with engine.connect() as conn:
        result = conn.execute(
            text("SELECT * FROM daily_summaries WHERE date = :date AND business_unit = :bu"),
            {"date": date, "bu": business_unit.upper()}
        )
        row = result.fetchone()
        columns = result.keys()

    if not row:
        raise HTTPException(
            status_code=404,
            detail=f"No summary found for BU '{business_unit}' on date {date}"
        )

    data = dict(zip(columns, row))
    return BUSummaryResponse(
        date=data["date"],
        business_unit=data["business_unit"],
        vulnerabilities=from_json(data["vulnerabilities"]) or [],
        total_open_vulns=data["total_open_vulns"],
        critical_count=data["critical_count"],
        high_count=data["high_count"],
        medium_count=data["medium_count"],
        low_count=data["low_count"],
    )


@router.get("/assets/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: str):
    """
    Get asset details with its open vulnerabilities.

    The asset_id can be the internal ID or the FQDN.
    """
    engine = get_engine()

    with engine.connect() as conn:
        # Try by ID first, then by FQDN
        result = conn.execute(
            text("SELECT * FROM normalized_assets WHERE id = :id OR fqdn = :fqdn"),
            {"id": asset_id, "fqdn": asset_id}
        )
        row = result.fetchone()
        columns = result.keys()

    if not row:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")

    asset = dict(zip(columns, row))
    fqdn = asset["fqdn"]

    # Get open vulns for this asset
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT * FROM normalized_vulns
                WHERE asset_fqdn = :fqdn AND status = 'open'
                ORDER BY severity DESC, first_seen DESC
            """),
            {"fqdn": fqdn}
        )
        vuln_rows = result.fetchall()
        vuln_columns = result.keys()

    vulns = []
    for vrow in vuln_rows:
        vdata = dict(zip(vuln_columns, vrow))
        vulns.append({
            "id": vdata["id"],
            "cve_id": vdata["cve_id"],
            "severity": vdata["severity"],
            "cvss_score": vdata["cvss_score"],
            "first_seen": vdata["first_seen"],
            "confidence": vdata["confidence"],
        })

    return AssetResponse(
        id=asset["id"],
        fqdn=asset["fqdn"],
        ip_address=asset["ip_address"],
        business_unit=asset["business_unit"],
        owner_email=asset["owner_email"],
        operating_system=asset["operating_system"],
        is_active=bool(asset["is_active"]),
        criticality_score=asset["criticality_score"] or 0.5,
        open_vulnerabilities=vulns,
    )


@router.get("/alerts", response_model=list[AlertResponse])
async def get_alerts(
    critical_threshold: int = Query(100, description="Alert if critical vulns exceed this"),
    high_threshold: int = Query(500, description="Alert if high vulns exceed this"),
):
    """
    Get alerts for business units exceeding vulnerability thresholds.

    Returns BUs that have more than the specified number of critical
    or high severity open vulnerabilities.
    """
    engine = get_engine()

    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT business_unit,
                       SUM(critical_count) as critical_count,
                       SUM(high_count) as high_count,
                       SUM(total_open_vulns) as total_open
                FROM daily_summaries
                WHERE date = (SELECT MAX(date) FROM daily_summaries)
                GROUP BY business_unit
            """)
        )
        rows = result.fetchall()

    alerts = []
    for row in rows:
        bu, critical, high, total = row
        exceeded = False
        alert_type = ""

        if critical > critical_threshold:
            exceeded = True
            alert_type = "critical_threshold_exceeded"
        elif high > high_threshold:
            exceeded = True
            alert_type = "high_threshold_exceeded"

        if exceeded:
            alerts.append(AlertResponse(
                business_unit=bu,
                critical_count=critical,
                high_count=high,
                total_open=total,
                threshold_exceeded=True,
                alert_type=alert_type,
            ))

    return alerts


@router.get("/dq-metrics", response_model=DQMetricsResponse)
async def get_dq_metrics():
    """
    Get data quality metrics from the latest pipeline run.

    Reports on missing fields, merge confidence, and other DQ indicators.
    """
    engine = get_engine()

    with engine.connect() as conn:
        # Asset counts
        result = conn.execute(text("SELECT COUNT(*) FROM normalized_assets"))
        total_assets = result.scalar() or 0

        result = conn.execute(
            text("SELECT COUNT(*) FROM normalized_assets WHERE owner_email IS NULL OR owner_email = ''")
        )
        missing_owner = result.scalar() or 0

        result = conn.execute(
            text("SELECT COUNT(*) FROM normalized_assets WHERE business_unit IS NULL OR business_unit = ''")
        )
        missing_bu = result.scalar() or 0

        # Vuln counts
        result = conn.execute(text("SELECT COUNT(*) FROM normalized_vulns"))
        total_vulns = result.scalar() or 0

        result = conn.execute(
            text("SELECT COUNT(*) FROM normalized_vulns WHERE confidence < 0.7")
        )
        low_confidence = result.scalar() or 0

        # DQ issues by type
        result = conn.execute(
            text("SELECT issue_type, COUNT(*) FROM dq_issues GROUP BY issue_type")
        )
        issues_by_type = {row[0]: row[1] for row in result.fetchall()}

    missing_owner_pct = (missing_owner / total_assets * 100) if total_assets > 0 else 0
    missing_bu_pct = (missing_bu / total_assets * 100) if total_assets > 0 else 0

    return DQMetricsResponse(
        total_assets=total_assets,
        total_vulnerabilities=total_vulns,
        missing_owner_percent=round(missing_owner_pct, 2),
        missing_business_unit_percent=round(missing_bu_pct, 2),
        low_confidence_merge_count=low_confidence,
        issues_by_type=issues_by_type,
        generated_at=datetime.utcnow().isoformat() + "Z",
    )
