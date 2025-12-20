"""
Normalizer tool for transforming source data to unified schema.

This is where the field mappings from manifest.yaml are applied.
The normalizer also computes derived fields and logs DQ issues.
"""

import hashlib
import time
from datetime import datetime, timezone
from typing import Any

from src.tools.base import BaseTool, ToolResult
from src.models.schemas import SourceType, Severity, VulnStatus


# =============================================================================
# Field mappings - these correspond to manifest.yaml mappings section
# Externalized here as dicts so they could be loaded from config/learned
# =============================================================================

QUALYS_ASSET_MAPPING = {
    "qid": "source_id",
    "hostname": "fqdn",
    "ip": "ip_address",
    "last_seen": "last_seen",
    "os": "operating_system",
    "owner": "owner_email",
}

CMDB_ASSET_MAPPING = {
    "asset_id": "source_id",
    "fqdn": "fqdn",
    "business_unit": "business_unit",
    "owner_email": "owner_email",
    "created_at": "created_at",
}

QUALYS_VULN_MAPPING = {
    "scanner_vuln_id": "source_vuln_id",
    "hostname": "asset_fqdn",
    "ip": "asset_ip",
    "cve": "cve_id",
    "severity": "severity_raw",
    "detected_at": "first_seen",
    "resolved_at": "resolved_at",
}

TENABLE_VULN_MAPPING = {
    "plugin_id": "source_vuln_id",
    "asset_fqdn": "asset_fqdn",
    "asset_ip": "asset_ip",
    "cve": "cve_id",
    "cvss": "cvss_score",
    "vpr": "vpr_score",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
    "status": "status_raw",
}

# Business unit criticality weights (from manifest.yaml)
BU_CRITICALITY = {
    "FIN": 1.0,
    "ENG": 0.8,
    "HR": 0.7,
    "SALES": 0.6,
    "PLATFORM": 0.5,
}
DEFAULT_CRITICALITY = 0.5


class NormalizerTool(BaseTool):
    """
    Transforms source-specific records to unified schema.

    Key responsibilities:
    1. Apply field mappings (source column -> normalized column)
    2. Compute derived fields (is_active, age_days, criticality_score)
    3. Convert severity scales (CVSS 0-10 -> unified 1-5)
    4. Detect and log data quality issues
    """

    @property
    def name(self) -> str:
        return "normalizer"

    @property
    def description(self) -> str:
        return "Maps source-specific fields to unified schema"

    def execute(
        self,
        records: list[dict],
        source_type: str,
        **kwargs
    ) -> ToolResult:
        """
        Normalize records from a specific source.

        Args:
            records: Raw records from source
            source_type: One of qualys_asset, cmdb_asset, qualys_vuln, tenable_vuln

        Returns:
            ToolResult with normalized records and DQ issues
        """
        start_time = time.time()
        traces = []
        dq_issues = []

        try:
            source = SourceType(source_type)
            traces.append(self._trace("normalize_start", {
                "source": source_type,
                "record_count": len(records),
            }))

            normalized = []
            for i, record in enumerate(records):
                try:
                    if source in (SourceType.QUALYS_ASSET, SourceType.CMDB_ASSET):
                        norm, issues = self._normalize_asset(record, source)
                    else:
                        norm, issues = self._normalize_vuln(record, source)

                    normalized.append(norm)
                    dq_issues.extend(issues)

                except Exception as e:
                    dq_issues.append({
                        "type": "normalization_error",
                        "source": source_type,
                        "record_index": i,
                        "error": str(e),
                    })

            traces.append(self._trace("normalize_complete", {
                "normalized_count": len(normalized),
                "dq_issue_count": len(dq_issues),
            }))

            return ToolResult(
                success=True,
                data=normalized,
                row_count=len(normalized),
                decision_trace=traces,
                dq_issues=dq_issues,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            return ToolResult(
                success=False,
                error=str(e),
                decision_trace=traces,
                dq_issues=dq_issues,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _normalize_asset(
        self,
        record: dict,
        source: SourceType
    ) -> tuple[dict, list[dict]]:
        """Normalize a single asset record."""
        dq_issues = []

        # Select mapping based on source
        if source == SourceType.QUALYS_ASSET:
            mapping = QUALYS_ASSET_MAPPING
        else:
            mapping = CMDB_ASSET_MAPPING

        # Apply field mapping
        normalized = {}
        for src_field, dest_field in mapping.items():
            normalized[dest_field] = record.get(src_field)

        # Generate unique ID based on FQDN (primary matching key)
        fqdn = normalized.get("fqdn", "")
        normalized["id"] = self._generate_id(f"asset:{fqdn}")

        # Track source
        normalized["sources"] = [source.value]
        normalized["source_ids"] = {source.value: normalized.get("source_id", "")}

        # Compute derived fields
        normalized["is_active"] = self._compute_is_active(normalized.get("last_seen"))
        normalized["age_days"] = self._compute_age_days(normalized.get("created_at"))
        normalized["criticality_score"] = self._compute_criticality(
            normalized.get("business_unit"),
            normalized.get("last_seen"),
        )

        # Check for DQ issues
        if not normalized.get("owner_email"):
            dq_issues.append({
                "type": "missing_field",
                "source": source.value,
                "record_id": normalized.get("source_id", "unknown"),
                "field": "owner_email",
                "severity": "warning",
            })

        if not normalized.get("fqdn"):
            dq_issues.append({
                "type": "missing_field",
                "source": source.value,
                "record_id": normalized.get("source_id", "unknown"),
                "field": "fqdn",
                "severity": "error",
            })

        return normalized, dq_issues

    def _normalize_vuln(
        self,
        record: dict,
        source: SourceType
    ) -> tuple[dict, list[dict]]:
        """Normalize a single vulnerability record."""
        dq_issues = []

        # Select mapping based on source
        if source == SourceType.QUALYS_VULN:
            mapping = QUALYS_VULN_MAPPING
        else:
            mapping = TENABLE_VULN_MAPPING

        # Apply field mapping
        normalized = {}
        for src_field, dest_field in mapping.items():
            value = record.get(src_field)
            # Convert numeric strings
            if dest_field in ("cvss_score", "vpr_score", "severity_raw") and value:
                try:
                    value = float(value)
                except (ValueError, TypeError):
                    pass
            normalized[dest_field] = value

        # Generate unique ID based on (asset_fqdn, cve_id)
        fqdn = normalized.get("asset_fqdn", "")
        cve = normalized.get("cve_id", "")
        normalized["id"] = self._generate_id(f"vuln:{fqdn}:{cve}:{source.value}")

        # Track source
        normalized["sources"] = [source.value]
        normalized["source_vuln_ids"] = {source.value: normalized.get("source_vuln_id", "")}

        # Convert to unified severity (1-5 scale)
        normalized["severity"] = self._unify_severity(
            cvss=normalized.get("cvss_score"),
            raw_severity=normalized.get("severity_raw"),
        )

        # Unify status
        normalized["status"] = self._unify_status(
            status_raw=normalized.get("status_raw"),
            resolved_at=normalized.get("resolved_at"),
        )

        # Clean up intermediate fields
        normalized.pop("severity_raw", None)
        normalized.pop("status_raw", None)

        # Check for DQ issues
        if not normalized.get("cve_id"):
            dq_issues.append({
                "type": "missing_field",
                "source": source.value,
                "record_id": normalized.get("source_vuln_id", "unknown"),
                "field": "cve_id",
                "severity": "error",
            })

        if not normalized.get("asset_fqdn"):
            dq_issues.append({
                "type": "missing_field",
                "source": source.value,
                "record_id": normalized.get("source_vuln_id", "unknown"),
                "field": "asset_fqdn",
                "severity": "error",
            })

        return normalized, dq_issues

    def _generate_id(self, key: str) -> str:
        """Generate deterministic ID from key."""
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def _compute_is_active(self, last_seen: str | None) -> bool:
        """Asset is active if seen within last 30 days."""
        if not last_seen:
            return True  # Assume active if unknown

        try:
            seen = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            return (now - seen).days <= 30
        except Exception:
            return True

    def _compute_age_days(self, created_at: str | None) -> int | None:
        """Days since asset was created."""
        if not created_at:
            return None

        try:
            created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            return (now - created).days
        except Exception:
            return None

    def _compute_criticality(
        self,
        business_unit: str | None,
        last_seen: str | None
    ) -> float:
        """
        Compute asset criticality score (0-1).

        Formula: bu_weight * recency_factor
        - BU weight from manifest (FIN=1.0, ENG=0.8, etc.)
        - Recency factor: 1.0 if seen today, decays over 90 days to 0.5
        """
        bu_weight = BU_CRITICALITY.get(business_unit, DEFAULT_CRITICALITY)

        recency_factor = 1.0
        if last_seen:
            try:
                seen = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                days_ago = (now - seen).days
                # Linear decay from 1.0 to 0.5 over 90 days
                recency_factor = max(0.5, 1.0 - (days_ago / 180))
            except Exception:
                pass

        return round(bu_weight * recency_factor, 3)

    def _unify_severity(
        self,
        cvss: float | None,
        raw_severity: float | int | None
    ) -> int:
        """
        Convert to unified 1-5 severity scale.

        Prefers CVSS when available (more granular).
        Falls back to raw severity (Qualys 1-5 scale).
        """
        if cvss is not None:
            try:
                cvss = float(cvss)
                if cvss >= 9.0:
                    return Severity.CRITICAL.value
                elif cvss >= 7.0:
                    return Severity.HIGH.value
                elif cvss >= 4.0:
                    return Severity.MEDIUM.value
                elif cvss > 0:
                    return Severity.LOW.value
                else:
                    return Severity.INFO.value
            except (ValueError, TypeError):
                pass

        if raw_severity is not None:
            try:
                raw = int(raw_severity)
                # Qualys already uses 1-5, just clamp
                return max(1, min(5, raw))
            except (ValueError, TypeError):
                pass

        return Severity.MEDIUM.value  # Default if unknown

    def _unify_status(
        self,
        status_raw: str | None,
        resolved_at: str | None
    ) -> str:
        """
        Determine unified status.

        Resolved if:
        - status_raw is 'closed' or 'resolved'
        - OR resolved_at timestamp is present
        """
        if status_raw:
            if status_raw.lower() in ("closed", "resolved", "fixed"):
                return VulnStatus.RESOLVED.value

        if resolved_at:
            return VulnStatus.RESOLVED.value

        return VulnStatus.OPEN.value
