"""
Tests for Pydantic data models.

These tests verify model validation, serialization, and derived field computation.
"""

from datetime import datetime, timezone
from uuid import UUID

import pytest

from models.asset import Asset, QualysAsset, CMDBAsset
from models.vulnerability import (
    Vulnerability,
    QualysVulnerability,
    TenableVulnerability,
    VulnerabilityStatus,
)


class TestQualysAsset:
    """Tests for QualysAsset model."""

    def test_valid_qualys_asset(self, sample_qualys_asset):
        """Test creating a valid Qualys asset."""
        assert sample_qualys_asset.qid == "Q-A-001"
        assert sample_qualys_asset.hostname == "web-01.acme.local"
        assert sample_qualys_asset.ip == "10.0.1.10"
        assert sample_qualys_asset.os == "Ubuntu 22.04"

    def test_qualys_asset_datetime_parsing(self):
        """Test datetime string parsing."""
        asset = QualysAsset(
            qid="Q-A-001",
            hostname="test.local",
            ip="10.0.0.1",
            last_seen="2025-08-25T10:15:00Z",
        )
        assert isinstance(asset.last_seen, datetime)


class TestCMDBAsset:
    """Tests for CMDBAsset model."""

    def test_valid_cmdb_asset(self, sample_cmdb_asset):
        """Test creating a valid CMDB asset."""
        assert sample_cmdb_asset.business_unit == "ENG"
        assert sample_cmdb_asset.owner_email == "alice@acme.com"
        assert isinstance(sample_cmdb_asset.asset_id, UUID)

    def test_cmdb_asset_optional_fields(self):
        """Test CMDB asset with missing optional fields."""
        asset = CMDBAsset(
            asset_id=UUID("11111111-1111-1111-1111-111111111111"),
            fqdn="test.local",
            created_at="2024-01-01T00:00:00Z",
        )
        assert asset.business_unit is None
        assert asset.owner_email is None


class TestAsset:
    """Tests for unified Asset model."""

    def test_asset_from_qualys(self, sample_qualys_asset):
        """Test creating unified Asset from Qualys source."""
        asset = Asset.from_qualys(sample_qualys_asset)

        assert asset.fqdn == sample_qualys_asset.hostname
        assert asset.ip_address == sample_qualys_asset.ip
        assert asset.os == sample_qualys_asset.os
        assert "qualys" in asset.sources

    def test_asset_from_cmdb(self, sample_cmdb_asset):
        """Test creating unified Asset from CMDB source."""
        asset = Asset.from_cmdb(sample_cmdb_asset)

        assert asset.fqdn == sample_cmdb_asset.fqdn
        assert asset.business_unit == sample_cmdb_asset.business_unit
        assert asset.asset_id == sample_cmdb_asset.asset_id
        assert "cmdb" in asset.sources

    def test_compute_derived_fields(self, sample_cmdb_asset):
        """Test derived field computation."""
        asset = Asset.from_cmdb(sample_cmdb_asset)

        # Use a fixed reference date for testing
        ref_date = datetime(2025, 8, 30, 0, 0, 0, tzinfo=timezone.utc)
        asset.last_seen = datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc)
        asset.compute_derived_fields(ref_date)

        # Should be active (seen within 30 days)
        assert asset.is_active is True

        # Age should be calculated from created_at
        assert asset.age_days > 0

        # Criticality should include BU weight for ENG
        assert asset.criticality_score >= 50  # Base score
        assert asset.criticality_score <= 100

    def test_is_active_false_when_stale(self, sample_cmdb_asset):
        """Test is_active is False for stale assets."""
        asset = Asset.from_cmdb(sample_cmdb_asset)

        ref_date = datetime(2025, 8, 30, 0, 0, 0, tzinfo=timezone.utc)
        asset.last_seen = datetime(2025, 7, 1, 0, 0, 0, tzinfo=timezone.utc)  # 60 days ago
        asset.compute_derived_fields(ref_date)

        assert asset.is_active is False

    def test_criticality_by_business_unit(self, sample_cmdb_asset):
        """Test criticality varies by business unit."""
        scores = {}

        for bu in ["FIN", "ENG", "HR", "SALES", "PLATFORM"]:
            sample_cmdb_asset.business_unit = bu
            asset = Asset.from_cmdb(sample_cmdb_asset)
            asset.last_seen = datetime(2025, 8, 25, 0, 0, 0, tzinfo=timezone.utc)
            asset.compute_derived_fields(datetime(2025, 8, 30, 0, 0, 0, tzinfo=timezone.utc))
            scores[bu] = asset.criticality_score

        # FIN should have highest criticality
        assert scores["FIN"] > scores["SALES"]
        assert scores["PLATFORM"] > scores["SALES"]


class TestQualysVulnerability:
    """Tests for QualysVulnerability model."""

    def test_valid_qualys_vuln(self, sample_qualys_vuln):
        """Test creating a valid Qualys vulnerability."""
        assert sample_qualys_vuln.cve == "CVE-2024-12345"
        assert sample_qualys_vuln.severity == 4
        assert sample_qualys_vuln.resolved_at is None

    def test_qualys_vuln_resolved(self):
        """Test resolved vulnerability."""
        vuln = QualysVulnerability(
            scanner_vuln_id="Q-V-1003",
            hostname="test.local",
            ip="10.0.0.1",
            cve="CVE-2022-5678",
            severity=3,
            detected_at="2025-08-20T06:00:00Z",
            resolved_at="2025-08-28T13:00:00Z",
        )
        assert vuln.resolved_at is not None


class TestTenableVulnerability:
    """Tests for TenableVulnerability model."""

    def test_valid_tenable_vuln(self, sample_tenable_vuln):
        """Test creating a valid Tenable vulnerability."""
        assert sample_tenable_vuln.cve == "CVE-2024-12345"
        assert sample_tenable_vuln.cvss == 8.7
        assert sample_tenable_vuln.vpr == 6.2
        assert sample_tenable_vuln.status == "open"


class TestVulnerability:
    """Tests for unified Vulnerability model."""

    def test_vuln_from_qualys(self, sample_qualys_vuln):
        """Test creating unified Vulnerability from Qualys source."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")
        vuln = Vulnerability.from_qualys(sample_qualys_vuln, asset_id)

        assert vuln.cve == sample_qualys_vuln.cve
        assert vuln.severity == sample_qualys_vuln.severity
        assert vuln.status == VulnerabilityStatus.OPEN
        assert "qualys" in vuln.sources

    def test_vuln_from_tenable(self, sample_tenable_vuln):
        """Test creating unified Vulnerability from Tenable source."""
        asset_id = UUID("11111111-1111-1111-1111-111111111111")
        vuln = Vulnerability.from_tenable(sample_tenable_vuln, asset_id)

        assert vuln.cve == sample_tenable_vuln.cve
        assert vuln.cvss == sample_tenable_vuln.cvss
        assert vuln.vpr == sample_tenable_vuln.vpr
        assert "tenable" in vuln.sources

    def test_cvss_to_severity_conversion(self):
        """Test CVSS to unified severity conversion."""
        # Critical: 9.0-10.0 -> 5
        assert Vulnerability.cvss_to_severity(10.0) == 5
        assert Vulnerability.cvss_to_severity(9.0) == 5

        # High: 7.0-8.9 -> 4
        assert Vulnerability.cvss_to_severity(8.9) == 4
        assert Vulnerability.cvss_to_severity(7.0) == 4

        # Medium: 4.0-6.9 -> 3
        assert Vulnerability.cvss_to_severity(6.9) == 3
        assert Vulnerability.cvss_to_severity(4.0) == 3

        # Low: 0.1-3.9 -> 2
        assert Vulnerability.cvss_to_severity(3.9) == 2
        assert Vulnerability.cvss_to_severity(0.1) == 2

        # None: 0 -> 1
        assert Vulnerability.cvss_to_severity(0) == 1

    def test_severity_label(self):
        """Test severity to label conversion."""
        assert Vulnerability.severity_to_label(5) == "critical"
        assert Vulnerability.severity_to_label(4) == "high"
        assert Vulnerability.severity_to_label(3) == "medium"
        assert Vulnerability.severity_to_label(2) == "low"
        assert Vulnerability.severity_to_label(1) == "info"

    def test_resolved_status_from_tenable(self):
        """Test resolved status detection from Tenable."""
        tenable = TenableVulnerability(
            plugin_id="30999",
            asset_fqdn="test.local",
            asset_ip="10.0.0.1",
            cve="CVE-2022-5678",
            cvss=6.5,
            vpr=5.0,
            first_seen="2025-08-20T06:05:00Z",
            last_seen="2025-08-28T12:30:00Z",
            status="closed",
        )
        asset_id = UUID("11111111-1111-1111-1111-111111111111")
        vuln = Vulnerability.from_tenable(tenable, asset_id)

        assert vuln.status == VulnerabilityStatus.RESOLVED
