"""
Tests for the Merger tool.

Verifies:
- Timestamp merge rules (min first_seen, max last_seen)
- Severity preference (CVSS over raw)
- Status resolution (temporal precedence)
- Confidence scoring
"""

import pytest

from src.tools.merger import MergerTool
from src.models.schemas import VulnStatus


class TestMergerVulns:
    """Test vulnerability merging."""

    def test_merge_timestamps(self):
        """Test first_seen=min, last_seen=max rule."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1",
                    "asset_fqdn": "host.local",
                    "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z",
                    "last_seen": "2025-08-25T08:00:00Z",
                    "sources": ["qualys_vuln"],
                    "source_vuln_ids": {"qualys_vuln": "Q1"},
                    "severity": 4,
                    "status": "open",
                },
                {
                    "id": "2",
                    "asset_fqdn": "host.local",
                    "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z",  # Later
                    "last_seen": "2025-08-29T09:30:00Z",  # Later
                    "sources": ["tenable_vuln"],
                    "source_vuln_ids": {"tenable_vuln": "T1"},
                    "severity": 4,
                    "cvss_score": 8.7,
                    "status": "open",
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)

        assert result.success
        merged = result.data["merged_records"][0]

        # first_seen should be earliest (Qualys)
        assert merged["first_seen"] == "2025-08-24T08:00:00Z"
        # last_seen should be latest (Tenable)
        assert merged["last_seen"] == "2025-08-29T09:30:00Z"

    def test_merge_severity_prefers_cvss(self):
        """Test that CVSS-based severity is preferred."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z", "severity": 3,
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                    "status": "open",
                    # No CVSS
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z", "severity": 4,
                    "cvss_score": 8.7,  # Has CVSS
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                    "status": "open",
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)
        merged = result.data["merged_records"][0]

        # Should use Tenable's severity (has CVSS)
        assert merged["severity"] == 4
        assert merged["cvss_score"] == 8.7

    def test_merge_status_resolved_wins_if_newer(self):
        """Test status resolution based on timestamps."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z",
                    "last_seen": "2025-08-25T08:00:00Z",  # Earlier
                    "status": "open",
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                    "severity": 4,
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z",
                    "last_seen": "2025-08-28T12:30:00Z",  # Later
                    "resolved_at": "2025-08-28T12:30:00Z",
                    "status": "resolved",
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                    "severity": 4,
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)
        merged = result.data["merged_records"][0]

        # Resolved is newer, so should be resolved
        assert merged["status"] == VulnStatus.RESOLVED.value

    def test_merge_combines_sources(self):
        """Test that merged record has both sources."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z", "severity": 4,
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                    "status": "open",
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z", "severity": 4,
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                    "status": "open",
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)
        merged = result.data["merged_records"][0]

        assert "qualys_vuln" in merged["sources"]
        assert "tenable_vuln" in merged["sources"]
        assert merged["source_vuln_ids"]["qualys_vuln"] == "Q1"
        assert merged["source_vuln_ids"]["tenable_vuln"] == "T1"

    def test_confidence_scoring(self):
        """Test that confidence is calculated."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "asset_ip": "1.1.1.1",
                    "cve_id": "CVE-2024-1111", "first_seen": "2025-08-24T08:00:00Z",
                    "severity": 4, "status": "open",
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "asset_ip": "1.1.1.1",
                    "cve_id": "CVE-2024-1111", "first_seen": "2025-08-24T09:00:00Z",
                    "severity": 4, "status": "open", "cvss_score": 8.7,
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)
        merged = result.data["merged_records"][0]
        decision = result.data["merge_decisions"][0]

        # Both sources agree, same FQDN, same IP = high confidence
        assert merged["confidence"] > 0.7
        assert "confidence_breakdown" in decision

    def test_low_confidence_flagged_as_dq_issue(self):
        """Test that low confidence merges are flagged."""
        merger = MergerTool()
        # Create a scenario with disagreement
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z",
                    "severity": 5, "status": "open",  # Critical
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z",
                    "severity": 2, "status": "resolved",  # Low + resolved = disagreement
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)

        # Should have DQ issue for low confidence
        low_conf_issues = [i for i in result.dq_issues if i.get("type") == "low_confidence_merge"]
        assert len(low_conf_issues) == 1

    def test_merge_decision_audit_trail(self):
        """Test that merge decisions are recorded."""
        merger = MergerTool()
        duplicate_groups = [{
            "match_key": "host.local|CVE-2024-1111",
            "records": [
                {
                    "id": "1", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T08:00:00Z", "severity": 4, "status": "open",
                    "sources": ["qualys_vuln"], "source_vuln_ids": {"qualys_vuln": "Q1"},
                },
                {
                    "id": "2", "asset_fqdn": "host.local", "cve_id": "CVE-2024-1111",
                    "first_seen": "2025-08-24T09:00:00Z", "severity": 4, "status": "open",
                    "sources": ["tenable_vuln"], "source_vuln_ids": {"tenable_vuln": "T1"},
                },
            ],
        }]

        result = merger.execute(duplicate_groups=duplicate_groups)
        decision = result.data["merge_decisions"][0]

        assert decision["match_key"] == "host.local|CVE-2024-1111"
        assert len(decision["source_records"]) == 2
        assert len(decision["resolutions"]) > 0
        assert "timestamp" in decision
