"""
Data Quality Reporter tool for computing DQ metrics.

This tool analyzes the processed data and generates metrics
about data quality, which helps stakeholders understand
the reliability of the vulnerability data.
"""

from datetime import datetime

from models.asset import Asset
from models.vulnerability import Vulnerability, VulnerabilityStatus
from models.common import DataQualityMetrics, DataQualityIssue, DataQualityIssueType
from tools.base import BaseTool, ToolResult


class DQReporterTool(BaseTool):
    """
    Computes data quality metrics across the unified dataset.

    Metrics include:
    - Missing field percentages
    - Conflict rates
    - Merge confidence distribution
    - Stale data detection

    Inputs:
        assets: List of unified Asset objects
        vulnerabilities: List of unified Vulnerability objects
        merge_decisions: List of MergeDecision objects
        issues: List of DataQualityIssue objects already detected

    Outputs:
        metrics: DataQualityMetrics object
        new_issues: Additional issues detected during analysis
    """

    name = "dq_reporter"
    description = "Computes data quality metrics and detects issues"

    async def execute(
        self,
        assets: list[Asset],
        vulnerabilities: list[Vulnerability],
        issues: list[DataQualityIssue] | None = None,
        **kwargs
    ) -> ToolResult:
        """Compute data quality metrics."""
        issues = issues or []
        new_issues: list[DataQualityIssue] = []

        metrics = DataQualityMetrics(computed_at=datetime.utcnow())

        # Asset metrics
        metrics.total_assets = len(assets)
        metrics.active_assets = sum(1 for a in assets if a.is_active)
        metrics.assets_missing_owner = sum(
            1 for a in assets if not a.owner_email
        )
        metrics.assets_missing_business_unit = sum(
            1 for a in assets if not a.business_unit
        )

        # Detect stale assets
        for asset in assets:
            if not asset.is_active:
                new_issues.append(DataQualityIssue(
                    issue_type=DataQualityIssueType.STALE_DATA,
                    entity_type="asset",
                    entity_id=str(asset.asset_id),
                    source="dq_check",
                    description=f"Asset {asset.fqdn} not seen in 30+ days",
                    severity="warning",
                ))

        # Vulnerability metrics
        metrics.total_vulnerabilities = len(vulnerabilities)
        metrics.open_vulnerabilities = sum(
            1 for v in vulnerabilities if v.status == VulnerabilityStatus.OPEN
        )
        metrics.resolved_vulnerabilities = sum(
            1 for v in vulnerabilities if v.status == VulnerabilityStatus.RESOLVED
        )
        metrics.critical_open = sum(
            1 for v in vulnerabilities
            if v.status == VulnerabilityStatus.OPEN and v.severity == 5
        )
        metrics.high_open = sum(
            1 for v in vulnerabilities
            if v.status == VulnerabilityStatus.OPEN and v.severity == 4
        )

        # Merge quality metrics
        confidence_scores = [v.confidence for v in vulnerabilities if v.confidence < 1.0]
        metrics.total_merges = len(confidence_scores)
        metrics.high_confidence_merges = sum(1 for c in confidence_scores if c >= 0.8)
        metrics.low_confidence_merges = sum(1 for c in confidence_scores if c < 0.5)

        # Flag low confidence merges
        for vuln in vulnerabilities:
            if vuln.confidence < 0.5:
                new_issues.append(DataQualityIssue(
                    issue_type=DataQualityIssueType.CONFLICT,
                    entity_type="vulnerability",
                    entity_id=str(vuln.vuln_id),
                    source="dq_check",
                    description=f"Low confidence merge ({vuln.confidence:.0%}) for {vuln.cve}",
                    severity="warning",
                ))

        # Aggregate issues by type
        all_issues = issues + new_issues
        for issue in all_issues:
            issue_type = issue.issue_type.value
            metrics.issues_by_type[issue_type] = (
                metrics.issues_by_type.get(issue_type, 0) + 1
            )

        return ToolResult.ok(
            data={
                "metrics": metrics,
                "new_issues": new_issues,
                "all_issues": all_issues,
            },
            total_issues=len(all_issues),
            new_issues_count=len(new_issues),
        )
