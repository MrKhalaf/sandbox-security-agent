"""
Normalizer tool for transforming source data to unified schemas.

This tool handles the transformation of source-specific data formats
into the unified Asset and Vulnerability models. It supports both
deterministic mapping rules and LLM-assisted field inference.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from models.asset import Asset, QualysAsset, CMDBAsset, AssetSource
from models.vulnerability import (
    Vulnerability,
    QualysVulnerability,
    TenableVulnerability,
    VulnerabilitySource,
)
from models.common import DataQualityIssue, DataQualityIssueType
from tools.base import BaseTool, ToolResult


class NormalizerTool(BaseTool):
    """
    Transforms source data into unified schema.

    This tool applies mapping rules to convert source-specific formats
    into the unified Asset and Vulnerability models.

    Inputs:
        data: List of source records (dicts)
        source_type: One of 'qualys_asset', 'cmdb_asset', 'qualys_vuln', 'tenable_vuln'
        asset_lookup: Optional dict mapping fqdn -> asset_id (for vulns)

    Outputs:
        normalized: List of unified model instances
        issues: List of data quality issues detected
        mapping_applied: Description of the mapping used
    """

    name = "normalizer"
    description = "Transforms source data into unified Asset/Vulnerability models"

    # Field mappings for each source type
    # These could be stored in config or learned by LLM
    MAPPINGS = {
        "qualys_asset": {
            "fqdn": "hostname",
            "ip_address": "ip",
            "os": "os",
            "owner_email": "owner",
            "last_seen": "last_seen",
        },
        "cmdb_asset": {
            "asset_id": "asset_id",
            "fqdn": "fqdn",
            "business_unit": "business_unit",
            "owner_email": "owner_email",
            "created_at": "created_at",
        },
        "qualys_vuln": {
            "scanner_vuln_id": "scanner_vuln_id",
            "hostname": "hostname",
            "ip": "ip",
            "cve": "cve",
            "severity": "severity",
            "detected_at": "detected_at",
            "resolved_at": "resolved_at",
        },
        "tenable_vuln": {
            "plugin_id": "plugin_id",
            "asset_fqdn": "asset_fqdn",
            "asset_ip": "asset_ip",
            "cve": "cve",
            "cvss": "cvss",
            "vpr": "vpr",
            "first_seen": "first_seen",
            "last_seen": "last_seen",
            "status": "status",
        },
    }

    async def execute(
        self,
        data: list[dict],
        source_type: str,
        asset_lookup: dict[str, UUID] | None = None,
        **kwargs
    ) -> ToolResult:
        """Normalize source data to unified schema."""
        if source_type not in self.MAPPINGS:
            return ToolResult.fail(f"Unknown source type: {source_type}")

        normalized = []
        issues: list[DataQualityIssue] = []

        for idx, record in enumerate(data):
            try:
                if source_type == "qualys_asset":
                    result, record_issues = self._normalize_qualys_asset(record, idx)
                elif source_type == "cmdb_asset":
                    result, record_issues = self._normalize_cmdb_asset(record, idx)
                elif source_type == "qualys_vuln":
                    result, record_issues = self._normalize_qualys_vuln(
                        record, idx, asset_lookup
                    )
                elif source_type == "tenable_vuln":
                    result, record_issues = self._normalize_tenable_vuln(
                        record, idx, asset_lookup
                    )
                else:
                    continue

                if result:
                    normalized.append(result)
                issues.extend(record_issues)

            except Exception as e:
                issues.append(DataQualityIssue(
                    issue_type=DataQualityIssueType.INVALID_FORMAT,
                    entity_type="asset" if "asset" in source_type else "vulnerability",
                    source=source_type,
                    description=f"Row {idx}: Failed to normalize - {str(e)}",
                    severity="error",
                ))

        return ToolResult.ok(
            data={
                "normalized": normalized,
                "issues": issues,
            },
            source_type=source_type,
            records_processed=len(data),
            records_normalized=len(normalized),
            issues_count=len(issues),
            mapping_applied=self.MAPPINGS[source_type],
        )

    def _normalize_qualys_asset(
        self,
        record: dict,
        idx: int
    ) -> tuple[Asset | None, list[DataQualityIssue]]:
        """Normalize a Qualys asset record."""
        issues = []

        # Check for missing required fields
        if not record.get("hostname"):
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="asset",
                entity_id=record.get("qid"),
                field_name="hostname",
                source="qualys",
                description=f"Row {idx}: Missing hostname",
            ))
            return None, issues

        # Parse the Qualys record
        qualys = QualysAsset(
            qid=record["qid"],
            hostname=record["hostname"],
            ip=record.get("ip", ""),
            last_seen=record["last_seen"],
            os=record.get("os"),
            owner=record.get("owner"),
        )

        # Convert to unified Asset
        asset = Asset.from_qualys(qualys)

        # Track data quality
        if not record.get("owner"):
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="asset",
                entity_id=record.get("qid"),
                field_name="owner",
                source="qualys",
                description=f"Row {idx}: Missing owner email",
                severity="warning",
            ))
            asset.data_quality_issues.append("missing_owner")

        return asset, issues

    def _normalize_cmdb_asset(
        self,
        record: dict,
        idx: int
    ) -> tuple[Asset | None, list[DataQualityIssue]]:
        """Normalize a CMDB asset record."""
        issues = []

        if not record.get("fqdn"):
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="asset",
                entity_id=record.get("asset_id"),
                field_name="fqdn",
                source="cmdb",
                description=f"Row {idx}: Missing FQDN",
            ))
            return None, issues

        # Parse the CMDB record
        cmdb = CMDBAsset(
            asset_id=record["asset_id"],
            fqdn=record["fqdn"],
            business_unit=record.get("business_unit"),
            owner_email=record.get("owner_email"),
            created_at=record["created_at"],
        )

        # Convert to unified Asset
        asset = Asset.from_cmdb(cmdb)

        # Track data quality
        if not record.get("business_unit"):
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="asset",
                entity_id=str(record.get("asset_id")),
                field_name="business_unit",
                source="cmdb",
                description=f"Row {idx}: Missing business unit",
                severity="warning",
            ))
            asset.data_quality_issues.append("missing_business_unit")

        return asset, issues

    def _normalize_qualys_vuln(
        self,
        record: dict,
        idx: int,
        asset_lookup: dict[str, UUID] | None
    ) -> tuple[Vulnerability | None, list[DataQualityIssue]]:
        """Normalize a Qualys vulnerability record."""
        issues = []

        # Parse the Qualys record
        qualys = QualysVulnerability(
            scanner_vuln_id=record["scanner_vuln_id"],
            hostname=record["hostname"],
            ip=record.get("ip", ""),
            cve=record["cve"],
            severity=int(record["severity"]),
            detected_at=record["detected_at"],
            resolved_at=record.get("resolved_at"),
        )

        # Resolve asset ID
        asset_id = None
        if asset_lookup:
            asset_id = asset_lookup.get(qualys.hostname)

        if not asset_id:
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="vulnerability",
                entity_id=qualys.scanner_vuln_id,
                field_name="asset_id",
                source="qualys",
                description=f"Row {idx}: Could not resolve asset for hostname {qualys.hostname}",
                severity="warning",
            ))
            # Create a placeholder UUID based on hostname
            from uuid import uuid5, NAMESPACE_DNS
            asset_id = uuid5(NAMESPACE_DNS, qualys.hostname)

        # Convert to unified Vulnerability
        vuln = Vulnerability.from_qualys(qualys, asset_id)

        return vuln, issues

    def _normalize_tenable_vuln(
        self,
        record: dict,
        idx: int,
        asset_lookup: dict[str, UUID] | None
    ) -> tuple[Vulnerability | None, list[DataQualityIssue]]:
        """Normalize a Tenable vulnerability record."""
        issues = []

        # Parse the Tenable record
        tenable = TenableVulnerability(
            plugin_id=record["plugin_id"],
            asset_fqdn=record["asset_fqdn"],
            asset_ip=record.get("asset_ip", ""),
            cve=record["cve"],
            cvss=float(record["cvss"]),
            vpr=float(record["vpr"]),
            first_seen=record["first_seen"],
            last_seen=record["last_seen"],
            status=record["status"],
        )

        # Resolve asset ID
        asset_id = None
        if asset_lookup:
            asset_id = asset_lookup.get(tenable.asset_fqdn)

        if not asset_id:
            issues.append(DataQualityIssue(
                issue_type=DataQualityIssueType.MISSING_FIELD,
                entity_type="vulnerability",
                entity_id=tenable.plugin_id,
                field_name="asset_id",
                source="tenable",
                description=f"Row {idx}: Could not resolve asset for FQDN {tenable.asset_fqdn}",
                severity="warning",
            ))
            from uuid import uuid5, NAMESPACE_DNS
            asset_id = uuid5(NAMESPACE_DNS, tenable.asset_fqdn)

        # Convert to unified Vulnerability
        vuln = Vulnerability.from_tenable(tenable, asset_id)

        return vuln, issues
