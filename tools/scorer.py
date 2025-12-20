"""
Scorer tool for computing derived fields on assets and vulnerabilities.

This tool handles post-merge computations like criticality scores,
is_active flags, and age calculations.
"""

from datetime import datetime

from models.asset import Asset
from models.vulnerability import Vulnerability
from tools.base import BaseTool, ToolResult


class ScorerTool(BaseTool):
    """
    Computes derived fields for assets and vulnerabilities.

    This tool runs after merging to calculate:
    - Asset: is_active, age_days, criticality_score
    - Vulnerability: days_open, severity_label

    Inputs:
        assets: List of Asset objects to score
        vulnerabilities: List of Vulnerability objects to score
        reference_date: Date for relative calculations (default: now)

    Outputs:
        assets: Scored assets
        vulnerabilities: Scored vulnerabilities
    """

    name = "scorer"
    description = "Computes derived fields like criticality scores and activity status"

    async def execute(
        self,
        assets: list[Asset] | None = None,
        vulnerabilities: list[Vulnerability] | None = None,
        reference_date: datetime | None = None,
        **kwargs
    ) -> ToolResult:
        """Score assets and vulnerabilities."""
        if reference_date is None:
            reference_date = datetime.utcnow()

        scored_assets = []
        scored_vulns = []

        if assets:
            for asset in assets:
                scored = self._score_asset(asset, reference_date)
                scored_assets.append(scored)

        if vulnerabilities:
            for vuln in vulnerabilities:
                scored = self._score_vulnerability(vuln, reference_date)
                scored_vulns.append(scored)

        return ToolResult.ok(
            data={
                "assets": scored_assets,
                "vulnerabilities": scored_vulns,
            },
            assets_scored=len(scored_assets),
            vulns_scored=len(scored_vulns),
            reference_date=reference_date.isoformat(),
        )

    def _score_asset(self, asset: Asset, reference_date: datetime) -> Asset:
        """Compute derived fields for an asset."""
        # Compute all derived fields
        asset.compute_derived_fields(reference_date)
        return asset

    def _score_vulnerability(
        self,
        vuln: Vulnerability,
        reference_date: datetime
    ) -> Vulnerability:
        """Compute derived fields for a vulnerability."""
        # Ensure severity label matches severity
        vuln.severity_label = Vulnerability.severity_to_label(vuln.severity)
        return vuln
