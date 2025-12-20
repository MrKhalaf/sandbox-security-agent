"""
Summarizer tool for producing Top N vulnerabilities per business unit.

Joins vulnerabilities with assets to get BU assignment,
filters for open vulns, and ranks by severity/recency/criticality.
"""

import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from src.tools.base import BaseTool, ToolResult
from src.models.schemas import VulnStatus, Severity


class SummarizerTool(BaseTool):
    """
    Produces Top N vulnerability summaries per business unit.

    Key responsibilities:
    1. Join vulns with assets to get business_unit
    2. Filter for open/unresolved vulnerabilities
    3. Sort by: severity (desc), recency (desc), asset criticality (desc)
    4. Produce Top N per BU and aggregate counts
    """

    @property
    def name(self) -> str:
        return "summarizer"

    @property
    def description(self) -> str:
        return "Produces Top N vulnerabilities per business unit"

    def execute(
        self,
        vulnerabilities: list[dict],
        assets: list[dict],
        top_n: int = 10,
        date: str | None = None,
        **kwargs
    ) -> ToolResult:
        """
        Generate vulnerability summaries by business unit.

        Args:
            vulnerabilities: Normalized/merged vulnerability records
            assets: Normalized/merged asset records
            top_n: Number of top vulns per BU (default: 10)
            date: Date for summary (default: today)

        Returns:
            ToolResult with summaries by BU and overall metrics
        """
        start_time = time.time()
        traces = []
        dq_issues = []

        try:
            summary_date = date or datetime.now(timezone.utc).strftime("%Y-%m-%d")

            traces.append(self._trace("summarize_start", {
                "vuln_count": len(vulnerabilities),
                "asset_count": len(assets),
                "top_n": top_n,
                "date": summary_date,
            }))

            # Build asset lookup by FQDN
            asset_map = {}
            for asset in assets:
                fqdn = asset.get("fqdn", "").lower()
                if fqdn:
                    asset_map[fqdn] = asset

            traces.append(self._trace("asset_map_built", {"mapped_count": len(asset_map)}))

            # Filter open vulns and enrich with asset data
            open_vulns = []
            unmapped_count = 0

            for vuln in vulnerabilities:
                # Only open vulns
                if vuln.get("status") != VulnStatus.OPEN.value:
                    continue

                # Match to asset
                fqdn = (vuln.get("asset_fqdn") or "").lower()
                asset = asset_map.get(fqdn)

                if asset:
                    enriched = dict(vuln)
                    enriched["business_unit"] = asset.get("business_unit", "UNKNOWN")
                    enriched["asset_criticality"] = asset.get("criticality_score", 0.5)
                    enriched["asset_owner"] = asset.get("owner_email")
                    open_vulns.append(enriched)
                else:
                    unmapped_count += 1
                    dq_issues.append({
                        "type": "unmapped_vuln",
                        "vuln_id": vuln.get("id"),
                        "asset_fqdn": fqdn,
                        "reason": "No matching asset in CMDB",
                    })

            traces.append(self._trace("vulns_filtered", {
                "open_count": len(open_vulns),
                "unmapped_count": unmapped_count,
            }))

            # Group by business unit
            by_bu: dict[str, list[dict]] = defaultdict(list)
            for vuln in open_vulns:
                bu = vuln.get("business_unit", "UNKNOWN")
                by_bu[bu].append(vuln)

            # Sort and take top N for each BU
            summaries = {}
            severity_counts = defaultdict(lambda: defaultdict(int))

            for bu, vulns in by_bu.items():
                # Sort: severity desc, first_seen desc (most recent first), criticality desc
                sorted_vulns = sorted(
                    vulns,
                    key=lambda v: (
                        -v.get("severity", 0),
                        v.get("first_seen", ""),  # desc = newer first, but string sort is asc
                        -v.get("asset_criticality", 0),
                    ),
                    reverse=False  # We negated severity/criticality, so ascending works
                )

                # Re-sort with proper timestamp handling
                sorted_vulns = self._sort_vulns(vulns)

                top_vulns = sorted_vulns[:top_n]

                # Count by severity for this BU
                critical = sum(1 for v in vulns if v.get("severity") == Severity.CRITICAL.value)
                high = sum(1 for v in vulns if v.get("severity") == Severity.HIGH.value)
                medium = sum(1 for v in vulns if v.get("severity") == Severity.MEDIUM.value)
                low = sum(1 for v in vulns if v.get("severity") in (Severity.LOW.value, Severity.INFO.value))

                summaries[bu] = {
                    "date": summary_date,
                    "business_unit": bu,
                    "vulnerabilities": [self._vuln_summary(v) for v in top_vulns],
                    "total_open_vulns": len(vulns),
                    "critical_count": critical,
                    "high_count": high,
                    "medium_count": medium,
                    "low_count": low,
                    "generated_at": datetime.utcnow().isoformat() + "Z",
                }

            # Overall totals
            total_stats = {
                "total_open_vulns": len(open_vulns),
                "total_critical": sum(s["critical_count"] for s in summaries.values()),
                "total_high": sum(s["high_count"] for s in summaries.values()),
                "total_medium": sum(s["medium_count"] for s in summaries.values()),
                "total_low": sum(s["low_count"] for s in summaries.values()),
                "business_units": list(summaries.keys()),
            }

            traces.append(self._trace("summarize_complete", {
                "bu_count": len(summaries),
                "total_open": len(open_vulns),
            }))

            return ToolResult(
                success=True,
                data={
                    "summaries": summaries,
                    "totals": total_stats,
                    "date": summary_date,
                },
                row_count=len(summaries),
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

    def _sort_vulns(self, vulns: list[dict]) -> list[dict]:
        """
        Sort vulnerabilities by severity, recency, and asset criticality.

        Order: severity DESC, first_seen DESC (newest first), criticality DESC
        """
        def sort_key(v):
            severity = v.get("severity", 0)
            criticality = v.get("asset_criticality", 0)

            # Parse first_seen for proper date sorting
            first_seen = v.get("first_seen", "")
            try:
                ts = datetime.fromisoformat(first_seen.replace("Z", "+00:00")).timestamp()
            except Exception:
                ts = 0

            # Return tuple: higher severity first, newer first, higher criticality first
            return (-severity, -ts, -criticality)

        return sorted(vulns, key=sort_key)

    def _vuln_summary(self, vuln: dict) -> dict:
        """Create summary dict for a vulnerability."""
        return {
            "id": vuln.get("id"),
            "cve_id": vuln.get("cve_id"),
            "severity": vuln.get("severity"),
            "severity_label": Severity(vuln.get("severity", 3)).name,
            "cvss_score": vuln.get("cvss_score"),
            "asset_fqdn": vuln.get("asset_fqdn"),
            "asset_owner": vuln.get("asset_owner"),
            "first_seen": vuln.get("first_seen"),
            "confidence": vuln.get("confidence"),
        }
