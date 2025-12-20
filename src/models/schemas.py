"""
Pydantic models for normalized assets and vulnerabilities.

Design decisions:
- Use Pydantic v2 for validation and serialization
- Separate "raw" source models from "normalized" unified models
- Include metadata fields for traceability (source, confidence, etc.)
- Make all timestamps timezone-aware strings (ISO 8601)
"""

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, computed_field


class SourceType(str, Enum):
    """Identifies the origin of a record."""
    QUALYS_ASSET = "qualys_asset"
    CMDB_ASSET = "cmdb_asset"
    QUALYS_VULN = "qualys_vuln"
    TENABLE_VULN = "tenable_vuln"


class VulnStatus(str, Enum):
    """Unified vulnerability status."""
    OPEN = "open"
    RESOLVED = "resolved"


class Severity(int, Enum):
    """Unified 1-5 severity scale."""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


# =============================================================================
# Source-specific models (raw data as received from scanners)
# =============================================================================

class QualysAssetRaw(BaseModel):
    """Raw asset data from Qualys CSV export."""
    qid: str
    hostname: str
    ip: str
    last_seen: str
    os: Optional[str] = None
    owner: Optional[str] = None


class CMDBAssetRaw(BaseModel):
    """Raw asset data from internal CMDB."""
    asset_id: str
    fqdn: str
    business_unit: Optional[str] = None
    owner_email: Optional[str] = None
    created_at: Optional[str] = None


class QualysVulnRaw(BaseModel):
    """Raw vulnerability data from Qualys CSV export."""
    scanner_vuln_id: str
    hostname: str
    ip: str
    cve: str
    severity: int  # 1-5 scale
    detected_at: str
    resolved_at: Optional[str] = None


class TenableVulnRaw(BaseModel):
    """Raw vulnerability data from Tenable CSV export."""
    plugin_id: str
    asset_fqdn: str
    asset_ip: str
    cve: str
    cvss: float  # 0-10 scale
    vpr: Optional[float] = None  # Vulnerability Priority Rating
    first_seen: str
    last_seen: str
    status: str  # "open" or "closed"


# =============================================================================
# Normalized unified models
# =============================================================================

class NormalizedAsset(BaseModel):
    """
    Unified asset representation after normalization.

    Key design: Use FQDN as the canonical identifier since it appears
    in both Qualys (hostname) and CMDB (fqdn) sources.
    """
    id: str = Field(description="Generated unique ID for the normalized asset")
    fqdn: str = Field(description="Fully qualified domain name (primary key for matching)")
    ip_address: Optional[str] = None
    business_unit: Optional[str] = None
    owner_email: Optional[str] = None
    operating_system: Optional[str] = None
    created_at: Optional[str] = None
    last_seen: Optional[str] = None

    # Derived fields
    is_active: bool = Field(default=True, description="Seen within last 30 days")
    age_days: Optional[int] = Field(default=None, description="Days since created_at")
    criticality_score: float = Field(default=0.5, description="0-1 score based on BU and recency")

    # Metadata
    sources: list[str] = Field(default_factory=list, description="Which sources contributed data")
    source_ids: dict[str, str] = Field(default_factory=dict, description="Original IDs by source")

    model_config = {"from_attributes": True}


class NormalizedVulnerability(BaseModel):
    """
    Unified vulnerability representation after normalization and merge.

    Key design: Match on (asset_fqdn, cve_id) tuple to deduplicate
    across Qualys and Tenable sources.
    """
    id: str = Field(description="Generated unique ID for the normalized vuln")
    asset_fqdn: str = Field(description="Links to NormalizedAsset.fqdn")
    asset_ip: Optional[str] = None
    cve_id: str = Field(description="CVE identifier (e.g., CVE-2024-12345)")

    # Unified severity (converted from source-specific scales)
    severity: Severity = Field(description="Unified 1-5 severity scale")
    cvss_score: Optional[float] = Field(default=None, description="CVSS score if available (0-10)")
    vpr_score: Optional[float] = Field(default=None, description="VPR score if available")

    # Status
    status: VulnStatus = Field(default=VulnStatus.OPEN)

    # Timestamps (merged from sources)
    first_seen: str = Field(description="Earliest detection across sources")
    last_seen: Optional[str] = Field(default=None, description="Most recent observation")
    resolved_at: Optional[str] = Field(default=None, description="When marked resolved (if applicable)")

    # Merge metadata
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Merge confidence score")
    sources: list[str] = Field(default_factory=list, description="Which sources contributed data")
    source_vuln_ids: dict[str, str] = Field(default_factory=dict, description="Original vuln IDs by source")

    model_config = {"from_attributes": True}


class MergeDecision(BaseModel):
    """
    Records the rationale for a merge decision.

    This provides explainability - you can trace back why
    two records were merged and how conflicts were resolved.
    """
    merged_vuln_id: str
    source_records: list[dict] = Field(description="Original records that were merged")
    match_key: str = Field(description="The key used for matching (e.g., 'web-01.acme.local|CVE-2024-12345')")

    # Conflict resolutions
    resolutions: list[dict] = Field(
        default_factory=list,
        description="List of {field, chosen_value, reason, alternatives}"
    )

    # Final confidence
    confidence: float
    confidence_breakdown: dict[str, float] = Field(
        default_factory=dict,
        description="How each factor contributed to confidence"
    )

    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")


class DataQualityIssue(BaseModel):
    """
    Records data quality problems found during normalization.

    These issues don't block processing but should be reported
    for the daily DQ metrics dashboard.
    """
    id: str
    source: SourceType
    record_id: str = Field(description="Original source record ID")
    issue_type: str = Field(description="Category: missing_field, invalid_value, conflict, etc.")
    field_name: str
    description: str
    severity: str = Field(default="warning", description="warning, error, info")
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")


class DailySummary(BaseModel):
    """Top N vulnerabilities for a business unit on a given date."""
    date: str = Field(description="ISO date (YYYY-MM-DD)")
    business_unit: str
    vulnerabilities: list[dict] = Field(description="Top N vulns with severity, CVE, asset info")
    total_open_vulns: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    generated_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")


class DQMetrics(BaseModel):
    """Aggregated data quality metrics for reporting."""
    total_assets: int
    total_vulnerabilities: int
    missing_owner_percent: float
    missing_business_unit_percent: float
    hostname_conflict_count: int
    low_confidence_merge_count: int = Field(description="Merges with confidence < 0.7")
    issues_by_type: dict[str, int] = Field(default_factory=dict)
    generated_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
