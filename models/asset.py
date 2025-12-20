"""
Asset models for the Security Agent.

Defines both source-specific models (for ingestion) and the unified
Asset model that all sources are normalized into.
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator


class AssetSource(str, Enum):
    """Sources of asset data."""

    QUALYS = "qualys"
    CMDB = "cmdb"


class QualysAsset(BaseModel):
    """
    Asset record from Qualys scanner.

    Maps directly to the assets_qualys.csv schema.
    """

    qid: str
    hostname: str
    ip: str
    last_seen: datetime
    os: str | None = None
    owner: str | None = None

    @field_validator("last_seen", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, datetime):
            return v
        if isinstance(v, str):
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        raise ValueError(f"Cannot parse datetime: {v}")


class CMDBAsset(BaseModel):
    """
    Asset record from internal CMDB.

    This is the authoritative source for organizational data
    like business unit and ownership.
    """

    asset_id: UUID
    fqdn: str
    business_unit: str | None = None
    owner_email: str | None = None
    created_at: datetime

    @field_validator("created_at", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> datetime:
        if isinstance(v, datetime):
            return v
        if isinstance(v, str):
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        raise ValueError(f"Cannot parse datetime: {v}")


class Asset(BaseModel):
    """
    Unified asset model.

    This is the normalized schema that all asset sources are transformed into.
    It includes both direct fields and derived/computed fields.
    """

    # Core identity
    asset_id: UUID = Field(default_factory=uuid4)
    fqdn: str  # Canonical hostname (from CMDB or Qualys hostname)
    ip_address: str

    # Organizational data (primarily from CMDB)
    business_unit: str | None = None
    owner_email: str | None = None

    # Technical data (primarily from Qualys)
    os: str | None = None

    # Temporal data
    created_at: datetime | None = None
    last_seen: datetime

    # Derived fields (computed during processing)
    is_active: bool = True  # last_seen within 30 days
    age_days: int = 0  # days since created_at
    criticality_score: float = 50.0  # 0-100 scale

    # Lineage and quality tracking
    sources: list[str] = Field(default_factory=list)
    source_ids: dict[str, str] = Field(default_factory=dict)  # source -> original ID
    data_quality_issues: list[str] = Field(default_factory=list)
    merge_confidence: float = 1.0  # 0-1, how confident we are in the merge

    class Config:
        json_encoders = {
            UUID: str,
            datetime: lambda v: v.isoformat() if v else None,
        }

    def compute_derived_fields(self, reference_date: datetime | None = None) -> None:
        """
        Compute derived fields based on current data.

        Args:
            reference_date: Date to compute relative fields against.
                           Defaults to current time.
        """
        if reference_date is None:
            reference_date = datetime.utcnow()

        # Is active: last seen within 30 days
        days_since_seen = (reference_date - self.last_seen).days
        self.is_active = days_since_seen <= 30

        # Age in days
        if self.created_at:
            self.age_days = (reference_date - self.created_at).days
        else:
            self.age_days = 0

        # Criticality score based on business unit and other factors
        self.criticality_score = self._compute_criticality()

    def _compute_criticality(self) -> float:
        """
        Compute asset criticality score (0-100).

        Formula considers:
        - Business unit importance
        - Whether asset is active
        - Age (older systems often more critical)
        """
        score = 50.0  # Base score

        # Business unit weights (financial and platform are most critical)
        bu_weights = {
            "FIN": 30,
            "PLATFORM": 25,
            "ENG": 20,
            "HR": 15,
            "SALES": 10,
        }
        if self.business_unit:
            score += bu_weights.get(self.business_unit.upper(), 0)

        # Active systems are more important
        if self.is_active:
            score += 10

        # Older systems often have more dependencies
        if self.age_days > 365:
            score += 10
        elif self.age_days > 180:
            score += 5

        return min(score, 100.0)

    @classmethod
    def from_qualys(cls, qualys: QualysAsset) -> "Asset":
        """Create an Asset from a Qualys record."""
        return cls(
            fqdn=qualys.hostname,
            ip_address=qualys.ip,
            os=qualys.os,
            owner_email=qualys.owner,
            last_seen=qualys.last_seen,
            sources=[AssetSource.QUALYS.value],
            source_ids={AssetSource.QUALYS.value: qualys.qid},
        )

    @classmethod
    def from_cmdb(cls, cmdb: CMDBAsset) -> "Asset":
        """Create an Asset from a CMDB record."""
        return cls(
            asset_id=cmdb.asset_id,
            fqdn=cmdb.fqdn,
            ip_address="",  # CMDB doesn't have IP
            business_unit=cmdb.business_unit,
            owner_email=cmdb.owner_email,
            created_at=cmdb.created_at,
            last_seen=cmdb.created_at,  # Use created_at as proxy
            sources=[AssetSource.CMDB.value],
            source_ids={AssetSource.CMDB.value: str(cmdb.asset_id)},
        )


class AssetSummary(BaseModel):
    """
    Lightweight asset summary for API responses.

    Used when we don't need full asset details.
    """

    asset_id: UUID
    fqdn: str
    business_unit: str | None
    is_active: bool
    criticality_score: float
    open_vuln_count: int = 0
    critical_vuln_count: int = 0
