"""
Deduplicator tool for identifying duplicate records.

Groups records that represent the same entity across sources
based on matching keys (FQDN for assets, FQDN+CVE for vulns).
"""

import time
from collections import defaultdict
from typing import Any

from src.tools.base import BaseTool, ToolResult


class DeduplicatorTool(BaseTool):
    """
    Identifies duplicate records across data sources.

    Key responsibilities:
    1. Group records by matching key(s)
    2. Return unique records and duplicate groups for merging
    3. Handle fuzzy matching (e.g., case-insensitive FQDN)

    The deduplicator does NOT merge - it just identifies what needs merging.
    This separation enables:
    - Testing dedup logic in isolation
    - Different merge strategies for different entity types
    """

    @property
    def name(self) -> str:
        return "deduplicator"

    @property
    def description(self) -> str:
        return "Identifies duplicate records across sources"

    def execute(
        self,
        records: list[dict],
        match_keys: list[str],
        case_sensitive: bool = False,
        **kwargs
    ) -> ToolResult:
        """
        Find duplicates based on matching keys.

        Args:
            records: All normalized records to check
            match_keys: Fields to use for matching (e.g., ["asset_fqdn", "cve_id"])
            case_sensitive: Whether to match case-sensitively

        Returns:
            ToolResult with:
            - unique_records: Records that have no duplicates
            - duplicate_groups: Groups of records that need merging
        """
        start_time = time.time()
        traces = []

        try:
            traces.append(self._trace("dedup_start", {
                "record_count": len(records),
                "match_keys": match_keys,
            }))

            # Group by composite key
            groups: dict[str, list[dict]] = defaultdict(list)

            for record in records:
                key = self._build_match_key(record, match_keys, case_sensitive)
                groups[key].append(record)

            # Separate unique from duplicates
            unique_records = []
            duplicate_groups = []

            for key, group in groups.items():
                if len(group) == 1:
                    unique_records.append(group[0])
                else:
                    duplicate_groups.append({
                        "match_key": key,
                        "records": group,
                        "source_count": len(set(r.get("sources", ["unknown"])[0] for r in group)),
                    })

            traces.append(self._trace("dedup_complete", {
                "unique_count": len(unique_records),
                "duplicate_group_count": len(duplicate_groups),
                "total_duplicates": sum(len(g["records"]) for g in duplicate_groups),
            }))

            return ToolResult(
                success=True,
                data={
                    "unique_records": unique_records,
                    "duplicate_groups": duplicate_groups,
                },
                row_count=len(records),
                decision_trace=traces,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            return ToolResult(
                success=False,
                error=str(e),
                decision_trace=traces,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _build_match_key(
        self,
        record: dict,
        match_keys: list[str],
        case_sensitive: bool
    ) -> str:
        """
        Build composite key for matching.

        Example: ["asset_fqdn", "cve_id"] -> "web-01.acme.local|CVE-2024-12345"
        """
        parts = []
        for key in match_keys:
            value = record.get(key, "")
            if value is None:
                value = ""
            if not case_sensitive:
                value = str(value).lower()
            else:
                value = str(value)
            parts.append(value)

        return "|".join(parts)
