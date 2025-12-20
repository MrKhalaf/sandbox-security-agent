"""
Merger tool for combining duplicate records with conflict resolution.

Takes groups of duplicate records and produces single merged records
with confidence scores and decision audit trail.
"""

import hashlib
import time
from datetime import datetime, timezone
from typing import Any

from src.tools.base import BaseTool, ToolResult
from src.models.schemas import Severity, VulnStatus


class MergerTool(BaseTool):
    """
    Merges duplicate records with deterministic conflict resolution.

    Merge policies (from manifest):
    - Timestamps: first_seen=min, last_seen=max, resolved_at=max
    - Severity: prefer CVSS when available
    - Status: most recent timestamp wins

    Confidence scoring:
    - source_agreement: 0.3 (do sources agree on key fields?)
    - fqdn_match: 0.3 (exact match vs fuzzy?)
    - ip_match: 0.2 (IPs match across sources?)
    - data_completeness: 0.2 (how many fields are populated?)
    """

    @property
    def name(self) -> str:
        return "merger"

    @property
    def description(self) -> str:
        return "Merges duplicate records with conflict resolution"

    def execute(
        self,
        duplicate_groups: list[dict],
        entity_type: str = "vulnerability",
        **kwargs
    ) -> ToolResult:
        """
        Merge groups of duplicate records.

        Args:
            duplicate_groups: From deduplicator output
            entity_type: "asset" or "vulnerability"

        Returns:
            ToolResult with merged records and merge decisions
        """
        start_time = time.time()
        traces = []
        dq_issues = []

        try:
            traces.append(self._trace("merge_start", {
                "group_count": len(duplicate_groups),
                "entity_type": entity_type,
            }))

            merged_records = []
            merge_decisions = []

            for group in duplicate_groups:
                records = group["records"]
                match_key = group["match_key"]

                if entity_type == "asset":
                    merged, decision = self._merge_assets(records, match_key)
                else:
                    merged, decision = self._merge_vulns(records, match_key)

                merged_records.append(merged)
                merge_decisions.append(decision)

                # Flag low confidence merges as DQ issues
                if decision["confidence"] < 0.7:
                    dq_issues.append({
                        "type": "low_confidence_merge",
                        "match_key": match_key,
                        "confidence": decision["confidence"],
                        "source_count": len(records),
                    })

            traces.append(self._trace("merge_complete", {
                "merged_count": len(merged_records),
                "low_confidence_count": len(dq_issues),
            }))

            return ToolResult(
                success=True,
                data={
                    "merged_records": merged_records,
                    "merge_decisions": merge_decisions,
                },
                row_count=len(merged_records),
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

    def _merge_vulns(
        self,
        records: list[dict],
        match_key: str
    ) -> tuple[dict, dict]:
        """
        Merge vulnerability records from multiple sources.

        Strategy:
        - first_seen: earliest across all sources
        - last_seen: latest across all sources
        - severity: prefer CVSS-based, fallback to max
        - status: most recent resolution wins
        - confidence: based on agreement and completeness
        """
        resolutions = []
        confidence_breakdown = {}

        # Start with first record as base
        merged = dict(records[0])

        # Generate new ID for merged record
        merged["id"] = self._generate_merged_id(match_key)

        # Collect all sources
        all_sources = []
        all_source_ids = {}
        for r in records:
            all_sources.extend(r.get("sources", []))
            all_source_ids.update(r.get("source_vuln_ids", {}))
        merged["sources"] = list(set(all_sources))
        merged["source_vuln_ids"] = all_source_ids

        # Merge timestamps: first_seen = min, last_seen = max
        first_seens = [r.get("first_seen") for r in records if r.get("first_seen")]
        last_seens = [r.get("last_seen") for r in records if r.get("last_seen")]
        resolved_ats = [r.get("resolved_at") for r in records if r.get("resolved_at")]

        if first_seens:
            merged["first_seen"] = min(first_seens)
            resolutions.append({
                "field": "first_seen",
                "chosen_value": merged["first_seen"],
                "reason": "earliest across sources",
                "alternatives": first_seens,
            })

        if last_seens:
            merged["last_seen"] = max(last_seens)
            resolutions.append({
                "field": "last_seen",
                "chosen_value": merged["last_seen"],
                "reason": "latest across sources",
                "alternatives": last_seens,
            })

        if resolved_ats:
            merged["resolved_at"] = max(resolved_ats)
            resolutions.append({
                "field": "resolved_at",
                "chosen_value": merged["resolved_at"],
                "reason": "latest resolution timestamp",
                "alternatives": resolved_ats,
            })

        # Merge severity: prefer record with CVSS score
        cvss_records = [r for r in records if r.get("cvss_score")]
        if cvss_records:
            # Use highest CVSS
            best = max(cvss_records, key=lambda r: r.get("cvss_score", 0))
            merged["severity"] = best.get("severity")
            merged["cvss_score"] = best.get("cvss_score")
            merged["vpr_score"] = best.get("vpr_score")
            resolutions.append({
                "field": "severity",
                "chosen_value": merged["severity"],
                "reason": "from highest CVSS source",
                "cvss": merged["cvss_score"],
            })
        else:
            # No CVSS, use max severity
            severities = [r.get("severity", 3) for r in records]
            merged["severity"] = max(severities)
            resolutions.append({
                "field": "severity",
                "chosen_value": merged["severity"],
                "reason": "max severity (no CVSS available)",
                "alternatives": severities,
            })

        # Merge status: resolved wins if any source says resolved
        statuses = [r.get("status") for r in records]
        if VulnStatus.RESOLVED.value in statuses:
            # But check if resolution is more recent than last open observation
            resolved_times = [r.get("resolved_at") for r in records if r.get("status") == VulnStatus.RESOLVED.value and r.get("resolved_at")]
            open_times = [r.get("last_seen") for r in records if r.get("status") == VulnStatus.OPEN.value and r.get("last_seen")]

            if resolved_times and open_times:
                latest_resolved = max(resolved_times)
                latest_open = max(open_times)
                if latest_resolved >= latest_open:
                    merged["status"] = VulnStatus.RESOLVED.value
                    resolutions.append({
                        "field": "status",
                        "chosen_value": "resolved",
                        "reason": "resolution timestamp is more recent",
                    })
                else:
                    merged["status"] = VulnStatus.OPEN.value
                    resolutions.append({
                        "field": "status",
                        "chosen_value": "open",
                        "reason": "open observation is more recent than resolution",
                    })
            elif resolved_times:
                merged["status"] = VulnStatus.RESOLVED.value
            else:
                merged["status"] = VulnStatus.OPEN.value
        else:
            merged["status"] = VulnStatus.OPEN.value

        # Calculate confidence
        confidence, breakdown = self._calculate_confidence(records)
        merged["confidence"] = confidence
        confidence_breakdown = breakdown

        decision = {
            "merged_vuln_id": merged["id"],
            "match_key": match_key,
            "source_records": [{"id": r.get("id"), "source": r.get("sources", ["unknown"])[0]} for r in records],
            "resolutions": resolutions,
            "confidence": confidence,
            "confidence_breakdown": breakdown,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }

        return merged, decision

    def _merge_assets(
        self,
        records: list[dict],
        match_key: str
    ) -> tuple[dict, dict]:
        """
        Merge asset records from multiple sources.

        Strategy:
        - CMDB is authoritative for business_unit
        - Qualys is authoritative for last_seen, OS
        - Combine owner emails, prefer CMDB
        """
        resolutions = []

        merged = dict(records[0])
        merged["id"] = self._generate_merged_id(match_key)

        # Collect sources
        all_sources = []
        all_source_ids = {}
        for r in records:
            all_sources.extend(r.get("sources", []))
            all_source_ids.update(r.get("source_ids", {}))
        merged["sources"] = list(set(all_sources))
        merged["source_ids"] = all_source_ids

        # CMDB authoritative for business_unit
        cmdb_records = [r for r in records if "cmdb_asset" in r.get("sources", [])]
        if cmdb_records:
            bu = cmdb_records[0].get("business_unit")
            if bu:
                merged["business_unit"] = bu
                resolutions.append({
                    "field": "business_unit",
                    "chosen_value": bu,
                    "reason": "CMDB is authoritative for BU",
                })

            owner = cmdb_records[0].get("owner_email")
            if owner:
                merged["owner_email"] = owner
                resolutions.append({
                    "field": "owner_email",
                    "chosen_value": owner,
                    "reason": "prefer CMDB owner",
                })

            created = cmdb_records[0].get("created_at")
            if created:
                merged["created_at"] = created

        # Qualys authoritative for last_seen
        qualys_records = [r for r in records if "qualys_asset" in r.get("sources", [])]
        if qualys_records:
            last_seen = qualys_records[0].get("last_seen")
            if last_seen:
                merged["last_seen"] = last_seen
                resolutions.append({
                    "field": "last_seen",
                    "chosen_value": last_seen,
                    "reason": "Qualys has latest scan data",
                })

            os_info = qualys_records[0].get("operating_system")
            if os_info:
                merged["operating_system"] = os_info

        # Recalculate derived fields
        merged["criticality_score"] = self._recalc_criticality(merged)

        confidence, breakdown = self._calculate_confidence(records)
        merged["confidence"] = confidence

        decision = {
            "merged_asset_id": merged["id"],
            "match_key": match_key,
            "source_records": [{"id": r.get("id"), "source": r.get("sources", ["unknown"])[0]} for r in records],
            "resolutions": resolutions,
            "confidence": confidence,
            "confidence_breakdown": breakdown,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }

        return merged, decision

    def _calculate_confidence(self, records: list[dict]) -> tuple[float, dict]:
        """
        Calculate merge confidence score (0-1).

        Factors:
        - source_agreement (0.3): Do sources agree on key fields?
        - fqdn_match (0.3): Exact FQDN match?
        - ip_match (0.2): IPs match across sources?
        - data_completeness (0.2): How complete is the merged record?
        """
        breakdown = {}

        # Source agreement: check if key fields match
        severities = set(r.get("severity") for r in records if r.get("severity") is not None)
        statuses = set(r.get("status") for r in records if r.get("status"))
        agreement_score = 1.0
        if len(severities) > 1:
            agreement_score -= 0.3  # Disagreement on severity
        if len(statuses) > 1:
            agreement_score -= 0.2  # Disagreement on status
        breakdown["source_agreement"] = max(0, agreement_score) * 0.3

        # FQDN match: all records have same FQDN?
        fqdns = set(r.get("asset_fqdn", r.get("fqdn", "")).lower() for r in records)
        fqdn_score = 1.0 if len(fqdns) == 1 else 0.5
        breakdown["fqdn_match"] = fqdn_score * 0.3

        # IP match
        ips = set(r.get("asset_ip", r.get("ip_address", "")) for r in records if r.get("asset_ip") or r.get("ip_address"))
        ip_score = 1.0 if len(ips) <= 1 else 0.7
        breakdown["ip_match"] = ip_score * 0.2

        # Data completeness
        all_fields = set()
        for r in records:
            all_fields.update(k for k, v in r.items() if v is not None)
        # Count "important" fields that are populated
        important = {"cve_id", "severity", "status", "first_seen", "asset_fqdn", "cvss_score"}
        populated = len(important & all_fields)
        completeness_score = populated / len(important)
        breakdown["data_completeness"] = completeness_score * 0.2

        total = sum(breakdown.values())
        return round(total, 3), breakdown

    def _generate_merged_id(self, match_key: str) -> str:
        """Generate ID for merged record."""
        return hashlib.sha256(f"merged:{match_key}".encode()).hexdigest()[:16]

    def _recalc_criticality(self, merged: dict) -> float:
        """Recalculate criticality after merge."""
        bu_weights = {"FIN": 1.0, "ENG": 0.8, "HR": 0.7, "SALES": 0.6, "PLATFORM": 0.5}
        bu = merged.get("business_unit")
        return bu_weights.get(bu, 0.5)
