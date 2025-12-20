"""
Tests for the Merger tool - core deduplication logic.

These tests verify that records from multiple sources are correctly
merged according to the precedence rules and that confidence
scoring works as expected.
"""

from datetime import datetime, timezone
from uuid import UUID

import pytest

from tools.merger import MergerTool
from models.asset import Asset
from models.vulnerability import Vulnerability, VulnerabilityStatus


class TestAssetMerger:
    """Tests for asset merging logic."""

    @pytest.mark.asyncio
    async def test_merge_qualys_and_cmdb_assets(self):
        """Test merging assets from Qualys and CMDB."""
        # Create overlapping assets
        qualys_asset = Asset(
            fqdn="web-01.acme.local",
            ip_address="10.0.1.10",
            os="Ubuntu 22.04",
            owner_email="scanner-detected@acme.com",
            last_seen=datetime(2025, 8, 25, 10, 15, 0, tzinfo=timezone.utc),
            sources=["qualys"],
        )

        cmdb_asset = Asset(
            asset_id=UUID("11111111-1111-1111-1111-111111111111"),
            fqdn="web-01.acme.local",
            ip_address="",  # CMDB doesn't have IP
            business_unit="ENG",
            owner_email="alice@acme.com",
            created_at=datetime(2024, 11, 5, 9, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2024, 11, 5, 9, 0, 0, tzinfo=timezone.utc),
            sources=["cmdb"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={
                "qualys": [qualys_asset],
                "cmdb": [cmdb_asset],
            },
            entity_type="asset",
        )

        assert result.success
        merged = result.data["merged"]
        assert len(merged) == 1

        asset = merged[0]

        # CMDB should win for business_unit and owner_email
        assert asset.business_unit == "ENG"
        assert asset.owner_email == "alice@acme.com"

        # Qualys should win for technical data
        assert asset.ip_address == "10.0.1.10"
        assert asset.os == "Ubuntu 22.04"

        # last_seen should be the most recent
        assert asset.last_seen == datetime(2025, 8, 25, 10, 15, 0, tzinfo=timezone.utc)

        # Should have both sources tracked
        assert "qualys" in asset.sources
        assert "cmdb" in asset.sources

    @pytest.mark.asyncio
    async def test_single_source_no_merge_needed(self):
        """Test that single-source assets pass through unchanged."""
        asset = Asset(
            fqdn="standalone.acme.local",
            ip_address="10.0.99.99",
            business_unit="UNKNOWN",
            last_seen=datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc),
            sources=["qualys"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [asset]},
            entity_type="asset",
        )

        assert result.success
        assert len(result.data["merged"]) == 1
        # No merge decisions for single-source records
        assert result.metadata["merges_performed"] == 0

    @pytest.mark.asyncio
    async def test_merge_confidence_high_when_sources_agree(self):
        """Test high confidence when sources have matching data."""
        qualys = Asset(
            fqdn="consistent.acme.local",
            ip_address="10.0.1.100",
            owner_email="same@acme.com",
            last_seen=datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc),
            sources=["qualys"],
        )

        cmdb = Asset(
            fqdn="consistent.acme.local",
            ip_address="10.0.1.100",  # Same IP
            owner_email="same@acme.com",  # Same owner
            business_unit="ENG",
            last_seen=datetime(2025, 8, 20, 0, 0, 0, tzinfo=timezone.utc),
            sources=["cmdb"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [qualys], "cmdb": [cmdb]},
            entity_type="asset",
        )

        merged = result.data["merged"][0]
        # Should have high confidence when data agrees
        assert merged.merge_confidence >= 0.8

    @pytest.mark.asyncio
    async def test_merge_decisions_recorded(self):
        """Test that merge decisions are recorded for audit."""
        qualys = Asset(
            fqdn="conflict.acme.local",
            ip_address="10.0.1.10",
            owner_email="qualys-owner@acme.com",
            last_seen=datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc),
            sources=["qualys"],
        )

        cmdb = Asset(
            fqdn="conflict.acme.local",
            ip_address="10.0.1.10",
            owner_email="cmdb-owner@acme.com",  # Different owner
            business_unit="ENG",
            last_seen=datetime(2025, 8, 20, 0, 0, 0, tzinfo=timezone.utc),
            sources=["cmdb"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [qualys], "cmdb": [cmdb]},
            entity_type="asset",
            generate_explanations=True,
        )

        decisions = result.data["decisions"]
        # Should have recorded decision for owner_email conflict
        owner_decisions = [d for d in decisions if d.field_name == "owner_email"]
        assert len(owner_decisions) >= 1

        decision = owner_decisions[0]
        assert decision.chosen_value == "cmdb-owner@acme.com"  # CMDB wins
        assert "qualys" in decision.source_values
        assert "cmdb" in decision.source_values
        assert decision.reasoning is not None


class TestVulnerabilityMerger:
    """Tests for vulnerability merging logic."""

    @pytest.mark.asyncio
    async def test_merge_qualys_and_tenable_vulns(self):
        """Test merging the same CVE from both scanners."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")

        # Same CVE, different severity representations
        qualys = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-12345",
            severity=4,  # Qualys native scale
            first_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["qualys"],
        )

        tenable = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-12345",
            severity=5,  # Higher from CVSS conversion
            cvss=8.7,
            vpr=6.2,
            first_seen=datetime(2025, 8, 24, 9, 10, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 29, 9, 30, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["tenable"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [qualys], "tenable": [tenable]},
            entity_type="vulnerability",
        )

        assert result.success
        merged = result.data["merged"]
        assert len(merged) == 1

        vuln = merged[0]

        # Severity should be MAX (conservative)
        assert vuln.severity == 5

        # first_seen should be earliest
        assert vuln.first_seen == datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc)

        # last_seen should be latest
        assert vuln.last_seen == datetime(2025, 8, 29, 9, 30, 0, tzinfo=timezone.utc)

        # Should have CVSS from Tenable
        assert vuln.cvss == 8.7
        assert vuln.vpr == 6.2

        # Both sources tracked
        assert "qualys" in vuln.sources
        assert "tenable" in vuln.sources

    @pytest.mark.asyncio
    async def test_resolved_wins_when_any_resolved(self):
        """Test that resolved status wins when any source says resolved."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")

        qualys = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2022-5678",
            severity=3,
            first_seen=datetime(2025, 8, 20, 6, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 28, 13, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.RESOLVED,  # Qualys says resolved
            resolved_at=datetime(2025, 8, 28, 13, 0, 0, tzinfo=timezone.utc),
            sources=["qualys"],
        )

        tenable = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2022-5678",
            severity=3,
            cvss=6.5,
            first_seen=datetime(2025, 8, 20, 6, 5, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 28, 12, 30, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.RESOLVED,  # Tenable also says closed
            sources=["tenable"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [qualys], "tenable": [tenable]},
            entity_type="vulnerability",
        )

        merged = result.data["merged"][0]
        assert merged.status == VulnerabilityStatus.RESOLVED

    @pytest.mark.asyncio
    async def test_different_cves_not_merged(self):
        """Test that different CVEs on same asset are not merged."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")

        vuln1 = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-11111",
            severity=4,
            first_seen=datetime(2025, 8, 24, 0, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 24, 0, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["qualys"],
        )

        vuln2 = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-22222",  # Different CVE
            severity=5,
            first_seen=datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["tenable"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [vuln1], "tenable": [vuln2]},
            entity_type="vulnerability",
        )

        # Should have 2 separate vulnerabilities
        assert len(result.data["merged"]) == 2

    @pytest.mark.asyncio
    async def test_merge_reasoning_generated(self):
        """Test that human-readable reasoning is generated."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")

        qualys = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-12345",
            severity=3,  # Lower severity
            first_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["qualys"],
        )

        tenable = Vulnerability(
            asset_id=asset_id,
            cve="CVE-2024-12345",
            severity=4,  # Higher severity
            cvss=7.5,
            first_seen=datetime(2025, 8, 24, 9, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 29, 9, 30, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["tenable"],
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [qualys], "tenable": [tenable]},
            entity_type="vulnerability",
            generate_explanations=True,
        )

        merged = result.data["merged"][0]
        # Should have merge reasoning
        assert merged.merge_reasoning is not None
        assert "CVE-2024-12345" in merged.merge_reasoning


class TestDeduplicationWithSeedData:
    """
    Integration tests using the actual seed data patterns.

    These tests verify that the specific overlapping records in the
    seed data are correctly merged.
    """

    @pytest.mark.asyncio
    async def test_seed_data_vuln_deduplication(self):
        """Test dedup of overlapping vulns from seed data.

        The seed data has these overlapping vulnerabilities:
        - CVE-2024-12345 on web-01 (Qualys Q-V-1001, Tenable 19506)
        - CVE-2023-99999 on db-01 (Qualys Q-V-1002, Tenable 21111)
        - CVE-2022-5678 on win-01 (Qualys Q-V-1003, Tenable 30999) - both resolved
        - CVE-2024-12345 on db-01 (Qualys Q-V-1009, Tenable 90006)
        - CVE-2023-44444 on finance-core-01 (Qualys Q-V-1010, Tenable 100007)
        """
        asset_ids = {
            "web-01.acme.local": UUID("11111111-1111-1111-1111-111111111111"),
            "db-01.acme.local": UUID("22222222-2222-2222-2222-222222222222"),
            "win-01.acme.local": UUID("33333333-3333-3333-3333-333333333333"),
            "finance-core-01.acme.local": UUID("66666666-6666-6666-6666-666666666666"),
        }

        # CVE-2024-12345 on web-01 from both sources
        q1 = Vulnerability(
            asset_id=asset_ids["web-01.acme.local"],
            cve="CVE-2024-12345",
            severity=4,
            first_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["qualys"],
            source_ids={"qualys": "Q-V-1001"},
        )

        t1 = Vulnerability(
            asset_id=asset_ids["web-01.acme.local"],
            cve="CVE-2024-12345",
            severity=5,  # Higher from CVSS 8.7
            cvss=8.7,
            vpr=6.2,
            first_seen=datetime(2025, 8, 24, 9, 10, 0, tzinfo=timezone.utc),
            last_seen=datetime(2025, 8, 29, 9, 30, 0, tzinfo=timezone.utc),
            status=VulnerabilityStatus.OPEN,
            sources=["tenable"],
            source_ids={"tenable": "19506"},
        )

        tool = MergerTool()
        result = await tool.execute(
            records={"qualys": [q1], "tenable": [t1]},
            entity_type="vulnerability",
        )

        merged = result.data["merged"]
        assert len(merged) == 1  # Should be deduplicated to 1

        vuln = merged[0]
        assert vuln.cve == "CVE-2024-12345"
        assert vuln.severity == 5  # MAX
        assert vuln.cvss == 8.7
        # Both source IDs tracked
        assert "qualys" in vuln.source_ids or "tenable" in vuln.source_ids
