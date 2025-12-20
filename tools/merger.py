"""
Merger tool for deduplicating and merging records from multiple sources.

This is the core of the agent's intelligence - it resolves conflicts between
overlapping records from different scanners using configurable rules and
LLM-assisted reasoning for edge cases.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from models.asset import Asset
from models.vulnerability import Vulnerability, VulnerabilityStatus
from models.common import MergeDecision, DataQualityIssue, DataQualityIssueType
from tools.base import BaseTool, ToolResult


class MergerTool(BaseTool):
    """
    Merges records from multiple sources with conflict resolution.

    This tool implements the core deduplication logic:
    1. Group records by matching key (FQDN for assets, FQDN+CVE for vulns)
    2. Apply precedence rules to resolve conflicts
    3. Compute confidence scores for merges
    4. Generate explanations for merge decisions

    Inputs:
        records: Dict mapping source name to list of records
        entity_type: 'asset' or 'vulnerability'
        generate_explanations: Whether to generate LLM explanations

    Outputs:
        merged: List of merged records
        decisions: List of MergeDecision objects for audit trail
        stats: Merge statistics
    """

    name = "merger"
    description = "Merges and deduplicates records from multiple sources"

    # Precedence rules: which source wins for each field
    ASSET_PRECEDENCE = {
        "business_unit": ["cmdb"],  # CMDB is authoritative
        "owner_email": ["cmdb", "qualys"],  # Prefer CMDB, fallback to Qualys
        "os": ["qualys"],  # Technical data from scanner
        "ip_address": ["qualys"],  # Scanner has live IP
        "created_at": ["cmdb"],  # Asset lifecycle from CMDB
        "last_seen": "latest",  # Special: take the most recent
    }

    VULN_PRECEDENCE = {
        "severity": "max",  # Conservative: take highest severity
        "cvss": ["tenable"],  # Tenable provides CVSS
        "vpr": ["tenable"],  # Tenable provides VPR
        "first_seen": "earliest",  # Take earliest detection
        "last_seen": "latest",  # Take latest observation
        "status": "resolved_wins",  # If any source says resolved, trust it
    }

    async def execute(
        self,
        records: dict[str, list],
        entity_type: str,
        generate_explanations: bool = True,
        **kwargs
    ) -> ToolResult:
        """Merge records from multiple sources."""
        if entity_type == "asset":
            return await self._merge_assets(records, generate_explanations)
        elif entity_type == "vulnerability":
            return await self._merge_vulnerabilities(records, generate_explanations)
        else:
            return ToolResult.fail(f"Unknown entity type: {entity_type}")

    async def _merge_assets(
        self,
        records: dict[str, list[Asset]],
        generate_explanations: bool
    ) -> ToolResult:
        """Merge asset records from multiple sources."""
        # Group by FQDN
        by_fqdn: dict[str, dict[str, Asset]] = {}

        for source, assets in records.items():
            for asset in assets:
                if asset.fqdn not in by_fqdn:
                    by_fqdn[asset.fqdn] = {}
                by_fqdn[asset.fqdn][source] = asset

        merged: list[Asset] = []
        decisions: list[MergeDecision] = []
        issues: list[DataQualityIssue] = []

        for fqdn, source_records in by_fqdn.items():
            if len(source_records) == 1:
                # No merge needed, single source
                source, asset = next(iter(source_records.items()))
                merged.append(asset)
                continue

            # Multiple sources - need to merge
            merged_asset, merge_decisions, merge_issues = self._merge_asset_records(
                fqdn, source_records, generate_explanations
            )
            merged.append(merged_asset)
            decisions.extend(merge_decisions)
            issues.extend(merge_issues)

        return ToolResult.ok(
            data={
                "merged": merged,
                "decisions": decisions,
                "issues": issues,
            },
            total_input=sum(len(r) for r in records.values()),
            total_output=len(merged),
            merges_performed=len([d for d in decisions if d]),
        )

    def _merge_asset_records(
        self,
        fqdn: str,
        source_records: dict[str, Asset],
        generate_explanations: bool
    ) -> tuple[Asset, list[MergeDecision], list[DataQualityIssue]]:
        """Merge multiple asset records for the same FQDN."""
        decisions = []
        issues = []

        # Start with CMDB as base if available, else first record
        if "cmdb" in source_records:
            base = source_records["cmdb"].model_copy()
        else:
            base = next(iter(source_records.values())).model_copy()

        # Compute base confidence from source agreement
        confidence = self._compute_asset_confidence(source_records)
        base.merge_confidence = confidence

        # Track all sources
        base.sources = list(source_records.keys())
        base.source_ids = {}
        for source, asset in source_records.items():
            base.source_ids.update(asset.source_ids)

        # Merge each field according to precedence
        for field, precedence in self.ASSET_PRECEDENCE.items():
            source_values = {
                src: getattr(asset, field)
                for src, asset in source_records.items()
                if getattr(asset, field) is not None
            }

            if not source_values:
                continue

            # Apply precedence rule
            if precedence == "latest":
                # Take the most recent timestamp
                chosen_value = max(source_values.values())
                chosen_source = [s for s, v in source_values.items() if v == chosen_value][0]
            elif isinstance(precedence, list):
                # Take from first available source in precedence order
                chosen_source = None
                chosen_value = None
                for src in precedence:
                    if src in source_values:
                        chosen_source = src
                        chosen_value = source_values[src]
                        break
                if chosen_value is None:
                    # Fallback to any available
                    chosen_source, chosen_value = next(iter(source_values.items()))
            else:
                chosen_source, chosen_value = next(iter(source_values.items()))

            setattr(base, field, chosen_value)

            # Record decision if there were conflicts
            if len(set(str(v) for v in source_values.values())) > 1:
                reasoning = self._generate_asset_merge_reasoning(
                    field, source_values, chosen_value, chosen_source
                ) if generate_explanations else None

                decisions.append(MergeDecision(
                    entity_type="asset",
                    entity_id=base.asset_id,
                    field_name=field,
                    chosen_value=chosen_value,
                    source_values=source_values,
                    confidence=confidence,
                    reasoning=reasoning or f"Applied precedence rule: {precedence}",
                    rule_applied=str(precedence),
                ))

                # Track as conflict issue
                issues.append(DataQualityIssue(
                    issue_type=DataQualityIssueType.CONFLICT,
                    entity_type="asset",
                    entity_id=str(base.asset_id),
                    field_name=field,
                    source="merge",
                    description=f"Conflict on {field}: {source_values}",
                    severity="info",
                ))

        return base, decisions, issues

    def _compute_asset_confidence(self, source_records: dict[str, Asset]) -> float:
        """Compute confidence score for asset merge."""
        if len(source_records) == 1:
            return 1.0

        score = 0.4  # Base score for having multiple sources

        # Check FQDN agreement (implicit - they're grouped by FQDN)
        score += 0.3

        # Check IP agreement
        ips = [a.ip_address for a in source_records.values() if a.ip_address]
        if len(set(ips)) == 1:
            score += 0.2

        # Check owner agreement
        owners = [a.owner_email for a in source_records.values() if a.owner_email]
        if len(set(owners)) == 1:
            score += 0.1

        return min(score, 1.0)

    def _generate_asset_merge_reasoning(
        self,
        field: str,
        source_values: dict[str, Any],
        chosen_value: Any,
        chosen_source: str
    ) -> str:
        """Generate human-readable explanation for asset merge decision."""
        sources_desc = ", ".join([f"{s}={v}" for s, v in source_values.items()])

        if field == "business_unit":
            return (
                f"Chose business_unit='{chosen_value}' from {chosen_source}. "
                f"CMDB is the authoritative source for organizational data. "
                f"Source values: {sources_desc}"
            )
        elif field == "owner_email":
            return (
                f"Chose owner_email='{chosen_value}' from {chosen_source}. "
                f"CMDB ownership records take precedence over scanner-detected owners. "
                f"Source values: {sources_desc}"
            )
        elif field == "last_seen":
            return (
                f"Chose last_seen='{chosen_value}' (most recent). "
                f"The latest observation from any source indicates current activity. "
                f"Source values: {sources_desc}"
            )
        else:
            return (
                f"Chose {field}='{chosen_value}' from {chosen_source} "
                f"based on source precedence. Source values: {sources_desc}"
            )

    async def _merge_vulnerabilities(
        self,
        records: dict[str, list[Vulnerability]],
        generate_explanations: bool
    ) -> ToolResult:
        """Merge vulnerability records from multiple sources."""
        # Group by (asset_id, CVE)
        by_key: dict[tuple[UUID, str], dict[str, Vulnerability]] = {}

        for source, vulns in records.items():
            for vuln in vulns:
                key = (vuln.asset_id, vuln.cve)
                if key not in by_key:
                    by_key[key] = {}
                by_key[key][source] = vuln

        merged: list[Vulnerability] = []
        decisions: list[MergeDecision] = []
        issues: list[DataQualityIssue] = []

        for key, source_records in by_key.items():
            if len(source_records) == 1:
                source, vuln = next(iter(source_records.items()))
                merged.append(vuln)
                continue

            merged_vuln, merge_decisions, merge_issues = self._merge_vuln_records(
                key, source_records, generate_explanations
            )
            merged.append(merged_vuln)
            decisions.extend(merge_decisions)
            issues.extend(merge_issues)

        return ToolResult.ok(
            data={
                "merged": merged,
                "decisions": decisions,
                "issues": issues,
            },
            total_input=sum(len(r) for r in records.values()),
            total_output=len(merged),
            merges_performed=len(decisions),
        )

    def _merge_vuln_records(
        self,
        key: tuple[UUID, str],
        source_records: dict[str, Vulnerability],
        generate_explanations: bool
    ) -> tuple[Vulnerability, list[MergeDecision], list[DataQualityIssue]]:
        """Merge multiple vulnerability records for the same (asset, CVE)."""
        decisions = []
        issues = []

        # Start with Tenable as base if available (richer data)
        if "tenable" in source_records:
            base = source_records["tenable"].model_copy()
        else:
            base = next(iter(source_records.values())).model_copy()

        # Compute confidence
        confidence = self._compute_vuln_confidence(source_records)
        base.confidence = confidence

        # Track all sources
        base.sources = list(source_records.keys())
        base.source_ids = {}
        for source, vuln in source_records.items():
            base.source_ids.update(vuln.source_ids)

        # Merge each field
        for field, precedence in self.VULN_PRECEDENCE.items():
            source_values = {
                src: getattr(vuln, field)
                for src, vuln in source_records.items()
                if getattr(vuln, field) is not None
            }

            if not source_values:
                continue

            if precedence == "max":
                chosen_value = max(source_values.values())
                chosen_source = [s for s, v in source_values.items() if v == chosen_value][0]
            elif precedence == "earliest":
                chosen_value = min(source_values.values())
                chosen_source = [s for s, v in source_values.items() if v == chosen_value][0]
            elif precedence == "latest":
                chosen_value = max(source_values.values())
                chosen_source = [s for s, v in source_values.items() if v == chosen_value][0]
            elif precedence == "resolved_wins":
                # If any source says resolved, trust it
                if VulnerabilityStatus.RESOLVED in source_values.values():
                    chosen_value = VulnerabilityStatus.RESOLVED
                    chosen_source = [s for s, v in source_values.items()
                                   if v == VulnerabilityStatus.RESOLVED][0]
                else:
                    chosen_value = VulnerabilityStatus.OPEN
                    chosen_source = next(iter(source_values.keys()))
            elif isinstance(precedence, list):
                chosen_source = None
                chosen_value = None
                for src in precedence:
                    if src in source_values:
                        chosen_source = src
                        chosen_value = source_values[src]
                        break
                if chosen_value is None:
                    chosen_source, chosen_value = next(iter(source_values.items()))
            else:
                chosen_source, chosen_value = next(iter(source_values.items()))

            setattr(base, field, chosen_value)

            # Record decision if there were conflicts
            if len(set(str(v) for v in source_values.values())) > 1:
                reasoning = self._generate_vuln_merge_reasoning(
                    field, source_values, chosen_value, chosen_source
                ) if generate_explanations else None

                decisions.append(MergeDecision(
                    entity_type="vulnerability",
                    entity_id=base.vuln_id,
                    field_name=field,
                    chosen_value=str(chosen_value),
                    source_values={k: str(v) for k, v in source_values.items()},
                    confidence=confidence,
                    reasoning=reasoning or f"Applied rule: {precedence}",
                    rule_applied=str(precedence),
                ))

        # Generate overall merge reasoning
        if generate_explanations and len(source_records) > 1:
            base.merge_reasoning = self._generate_overall_vuln_reasoning(
                key, source_records, base, decisions
            )

        return base, decisions, issues

    def _compute_vuln_confidence(self, source_records: dict[str, Vulnerability]) -> float:
        """Compute confidence score for vulnerability merge."""
        if len(source_records) == 1:
            return 0.8  # Single source = less confidence

        score = 0.5  # Base for multiple sources

        # CVE agreement (implicit)
        score += 0.2

        # Check severity agreement
        severities = [v.severity for v in source_records.values()]
        if len(set(severities)) == 1:
            score += 0.15
        elif max(severities) - min(severities) <= 1:
            score += 0.1  # Close agreement

        # Check status agreement
        statuses = [v.status for v in source_records.values()]
        if len(set(statuses)) == 1:
            score += 0.15

        return min(score, 1.0)

    def _generate_vuln_merge_reasoning(
        self,
        field: str,
        source_values: dict[str, Any],
        chosen_value: Any,
        chosen_source: str
    ) -> str:
        """Generate reasoning for vulnerability field merge."""
        sources_desc = ", ".join([f"{s}={v}" for s, v in source_values.items()])

        if field == "severity":
            return (
                f"Chose severity={chosen_value} (maximum). "
                f"For security, we take the most severe rating when sources disagree. "
                f"Source values: {sources_desc}"
            )
        elif field == "status":
            return (
                f"Chose status={chosen_value}. "
                f"Resolved status takes precedence as remediation is a confirmed action. "
                f"Source values: {sources_desc}"
            )
        elif field == "first_seen":
            return (
                f"Chose first_seen={chosen_value} (earliest). "
                f"The first detection across any scanner represents true discovery. "
                f"Source values: {sources_desc}"
            )
        elif field == "last_seen":
            return (
                f"Chose last_seen={chosen_value} (latest). "
                f"Most recent observation indicates current state. "
                f"Source values: {sources_desc}"
            )
        else:
            return f"Chose {field}={chosen_value} from {chosen_source}. Values: {sources_desc}"

    def _generate_overall_vuln_reasoning(
        self,
        key: tuple[UUID, str],
        source_records: dict[str, Vulnerability],
        merged: Vulnerability,
        decisions: list[MergeDecision]
    ) -> str:
        """Generate overall reasoning for a vulnerability merge."""
        asset_id, cve = key
        sources = list(source_records.keys())

        parts = [
            f"Merged {cve} from {len(sources)} sources: {', '.join(sources)}.",
            f"Final severity: {merged.severity} ({merged.severity_label}).",
            f"Status: {merged.status.value}.",
            f"Confidence: {merged.confidence:.0%}.",
        ]

        if decisions:
            parts.append(f"Resolved {len(decisions)} field conflict(s).")

        return " ".join(parts)
