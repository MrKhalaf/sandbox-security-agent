"""
Tests for the Deduplicator tool.

Verifies:
- Duplicate detection by match keys
- Case-insensitive matching
- Grouping logic
"""

import pytest

from src.tools.deduplicator import DeduplicatorTool


class TestDeduplicator:
    """Test deduplication logic."""

    def test_no_duplicates(self):
        """Test with all unique records."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "host1.local", "ip": "1.1.1.1"},
            {"fqdn": "host2.local", "ip": "1.1.1.2"},
            {"fqdn": "host3.local", "ip": "1.1.1.3"},
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"])

        assert result.success
        assert len(result.data["unique_records"]) == 3
        assert len(result.data["duplicate_groups"]) == 0

    def test_with_duplicates(self):
        """Test duplicate detection by FQDN."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "host1.local", "source": "qualys"},
            {"fqdn": "host1.local", "source": "cmdb"},  # duplicate
            {"fqdn": "host2.local", "source": "qualys"},
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"])

        assert result.success
        assert len(result.data["unique_records"]) == 1  # host2
        assert len(result.data["duplicate_groups"]) == 1  # host1 group

        group = result.data["duplicate_groups"][0]
        assert len(group["records"]) == 2
        assert group["match_key"] == "host1.local"

    def test_case_insensitive_matching(self):
        """Test that matching is case-insensitive by default."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "Host1.LOCAL", "source": "qualys"},
            {"fqdn": "host1.local", "source": "cmdb"},
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"], case_sensitive=False)

        assert result.success
        # Should be treated as duplicates
        assert len(result.data["duplicate_groups"]) == 1
        assert len(result.data["unique_records"]) == 0

    def test_case_sensitive_matching(self):
        """Test case-sensitive matching when enabled."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "Host1.LOCAL", "source": "qualys"},
            {"fqdn": "host1.local", "source": "cmdb"},
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"], case_sensitive=True)

        assert result.success
        # Should be treated as unique (case differs)
        assert len(result.data["unique_records"]) == 2
        assert len(result.data["duplicate_groups"]) == 0

    def test_composite_match_key(self):
        """Test matching on multiple fields (asset_fqdn, cve_id)."""
        dedup = DeduplicatorTool()
        records = [
            {"asset_fqdn": "host1.local", "cve_id": "CVE-2024-1111", "source": "qualys"},
            {"asset_fqdn": "host1.local", "cve_id": "CVE-2024-1111", "source": "tenable"},  # dup
            {"asset_fqdn": "host1.local", "cve_id": "CVE-2024-2222", "source": "qualys"},  # different CVE
            {"asset_fqdn": "host2.local", "cve_id": "CVE-2024-1111", "source": "qualys"},  # different host
        ]

        result = dedup.execute(records=records, match_keys=["asset_fqdn", "cve_id"])

        assert result.success
        assert len(result.data["unique_records"]) == 2  # host1/CVE-2222 and host2/CVE-1111
        assert len(result.data["duplicate_groups"]) == 1  # host1/CVE-1111 group

        group = result.data["duplicate_groups"][0]
        assert "host1.local|cve-2024-1111" in group["match_key"]
        assert len(group["records"]) == 2

    def test_missing_match_key_value(self):
        """Test handling of None values in match keys."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "host1.local"},
            {"fqdn": None},  # Missing FQDN
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"])

        assert result.success
        assert len(result.data["unique_records"]) == 2  # Treated as different

    def test_source_count_in_groups(self):
        """Test that duplicate groups report source count."""
        dedup = DeduplicatorTool()
        records = [
            {"fqdn": "host1.local", "sources": ["qualys"]},
            {"fqdn": "host1.local", "sources": ["tenable"]},
        ]

        result = dedup.execute(records=records, match_keys=["fqdn"])

        assert result.success
        group = result.data["duplicate_groups"][0]
        assert group["source_count"] == 2
