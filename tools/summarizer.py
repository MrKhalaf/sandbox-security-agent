"""
Summarizer tool for generating executive reports.

This tool produces the Top 10 unresolved vulnerabilities per business unit,
which is the primary output for executive stakeholders.
"""

from datetime import datetime
from uuid import UUID

from models.asset import Asset
from models.vulnerability import (
    Vulnerability,
    VulnerabilityStatus,
    VulnerabilitySummary,
    BusinessUnitSummary,
)
from tools.base import BaseTool, ToolResult


class SummarizerTool(BaseTool):
    """
    Generates Top N vulnerability summaries per business unit.

    This is the key deliverable for executives: a clear view of
    the most critical unresolved vulnerabilities by business area.

    Inputs:
        assets: List of unified Asset objects
        vulnerabilities: List of unified Vulnerability objects
        top_n: Number of vulnerabilities per BU (default: 10)

    Outputs:
        summaries: Dict mapping BU -> BusinessUnitSummary
        all_business_units: List of all BUs
        total_open: Total open vulnerabilities across all BUs
    """

    name = "summarizer"
    description = "Generates Top N vulnerability summaries per business unit"

    async def execute(
        self,
        assets: list[Asset],
        vulnerabilities: list[Vulnerability],
        top_n: int = 10,
        reference_date: datetime | None = None,
        **kwargs
    ) -> ToolResult:
        """Generate vulnerability summaries."""
        if reference_date is None:
            reference_date = datetime.utcnow()

        # Build asset lookup
        asset_by_id: dict[UUID, Asset] = {a.asset_id: a for a in assets}

        # Group vulnerabilities by business unit
        by_bu: dict[str, list[tuple[Vulnerability, Asset]]] = {}

        for vuln in vulnerabilities:
            asset = asset_by_id.get(vuln.asset_id)
            if not asset:
                continue

            bu = asset.business_unit or "UNKNOWN"
            if bu not in by_bu:
                by_bu[bu] = []
            by_bu[bu].append((vuln, asset))

        # Generate summary for each BU
        summaries: dict[str, BusinessUnitSummary] = {}

        for bu, vuln_asset_pairs in by_bu.items():
            summary = self._generate_bu_summary(
                bu, vuln_asset_pairs, top_n, reference_date
            )
            summaries[bu] = summary

        # Calculate totals
        total_open = sum(s.total_open_vulns for s in summaries.values())
        total_critical = sum(s.critical_count for s in summaries.values())

        return ToolResult.ok(
            data={
                "summaries": summaries,
                "all_business_units": list(summaries.keys()),
            },
            total_open=total_open,
            total_critical=total_critical,
            business_units_count=len(summaries),
        )

    def _generate_bu_summary(
        self,
        bu: str,
        vuln_asset_pairs: list[tuple[Vulnerability, Asset]],
        top_n: int,
        reference_date: datetime
    ) -> BusinessUnitSummary:
        """Generate summary for a single business unit."""
        # Filter to open vulnerabilities only
        open_vulns = [
            (v, a) for v, a in vuln_asset_pairs
            if v.status == VulnerabilityStatus.OPEN
        ]

        # Count by severity
        critical_count = sum(1 for v, a in open_vulns if v.severity == 5)
        high_count = sum(1 for v, a in open_vulns if v.severity == 4)
        medium_count = sum(1 for v, a in open_vulns if v.severity == 3)
        low_count = sum(1 for v, a in open_vulns if v.severity <= 2)

        # Sort by severity (desc), then recency (desc), then asset criticality (desc)
        sorted_vulns = sorted(
            open_vulns,
            key=lambda x: (
                -x[0].severity,
                -x[0].last_seen.timestamp(),
                -x[1].criticality_score,
            )
        )

        # Take top N
        top_vulns = sorted_vulns[:top_n]

        # Convert to summary objects
        top_summaries = []
        for vuln, asset in top_vulns:
            days_open = (reference_date - vuln.first_seen).days
            top_summaries.append(VulnerabilitySummary(
                vuln_id=vuln.vuln_id,
                cve=vuln.cve,
                severity=vuln.severity,
                severity_label=vuln.severity_label,
                cvss=vuln.cvss,
                asset_fqdn=asset.fqdn,
                asset_id=asset.asset_id,
                business_unit=bu,
                first_seen=vuln.first_seen,
                days_open=days_open,
                asset_criticality=asset.criticality_score,
            ))

        # Get unique assets
        unique_assets = set(a.asset_id for v, a in vuln_asset_pairs)

        return BusinessUnitSummary(
            business_unit=bu,
            total_assets=len(unique_assets),
            total_open_vulns=len(open_vulns),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            top_vulnerabilities=top_summaries,
        )
