"""
Tests for the Normalizer tool.

Verifies:
- Field mapping correctness
- Derived field calculations
- Severity unification
- DQ issue detection
"""

import pytest

from src.tools.normalizer import NormalizerTool
from src.models.schemas import Severity, VulnStatus


class TestNormalizerAssets:
    """Test asset normalization."""

    def test_normalize_qualys_asset_basic_fields(self, sample_qualys_assets):
        """Test that Qualys fields are mapped correctly."""
        normalizer = NormalizerTool()
        result = normalizer.execute(
            records=sample_qualys_assets,
            source_type="qualys_asset"
        )

        assert result.success
        assert len(result.data) == 2

        asset = result.data[0]
        assert asset["fqdn"] == "web-01.acme.local"
        assert asset["ip_address"] == "10.0.1.10"
        assert asset["operating_system"] == "Ubuntu 22.04"
        assert asset["owner_email"] == "alice@acme.com"
        assert "qualys_asset" in asset["sources"]

    def test_normalize_cmdb_asset_basic_fields(self, sample_cmdb_assets):
        """Test that CMDB fields are mapped correctly."""
        normalizer = NormalizerTool()
        result = normalizer.execute(
            records=sample_cmdb_assets,
            source_type="cmdb_asset"
        )

        assert result.success
        asset = result.data[0]
        assert asset["fqdn"] == "web-01.acme.local"
        assert asset["business_unit"] == "ENG"
        assert "cmdb_asset" in asset["sources"]

    def test_is_active_derivation(self):
        """Test is_active derived field."""
        normalizer = NormalizerTool()

        # Recent last_seen should be active
        records = [{"qid": "Q1", "hostname": "test.local", "ip": "1.1.1.1",
                   "last_seen": "2025-12-01T00:00:00Z", "os": "", "owner": ""}]
        result = normalizer.execute(records=records, source_type="qualys_asset")
        assert result.data[0]["is_active"] is True

        # Very old last_seen should be inactive
        records = [{"qid": "Q2", "hostname": "old.local", "ip": "1.1.1.2",
                   "last_seen": "2024-01-01T00:00:00Z", "os": "", "owner": ""}]
        result = normalizer.execute(records=records, source_type="qualys_asset")
        assert result.data[0]["is_active"] is False

    def test_criticality_by_business_unit(self, sample_cmdb_assets):
        """Test criticality score varies by BU."""
        normalizer = NormalizerTool()

        # FIN should have highest criticality
        fin_record = [{"asset_id": "1", "fqdn": "fin.local", "business_unit": "FIN",
                      "owner_email": "x@x.com", "created_at": "2024-01-01T00:00:00Z"}]
        eng_record = [{"asset_id": "2", "fqdn": "eng.local", "business_unit": "ENG",
                      "owner_email": "x@x.com", "created_at": "2024-01-01T00:00:00Z"}]

        fin_result = normalizer.execute(records=fin_record, source_type="cmdb_asset")
        eng_result = normalizer.execute(records=eng_record, source_type="cmdb_asset")

        # FIN should have higher criticality than ENG
        assert fin_result.data[0]["criticality_score"] > eng_result.data[0]["criticality_score"]

    def test_dq_issue_missing_owner(self):
        """Test DQ issue logged for missing owner."""
        normalizer = NormalizerTool()
        records = [{"qid": "Q1", "hostname": "test.local", "ip": "1.1.1.1",
                   "last_seen": "2025-08-01T00:00:00Z", "os": "Linux", "owner": None}]

        result = normalizer.execute(records=records, source_type="qualys_asset")
        assert result.success

        # Should have a DQ issue for missing owner
        owner_issues = [i for i in result.dq_issues if i.get("field") == "owner_email"]
        assert len(owner_issues) == 1
        assert owner_issues[0]["type"] == "missing_field"


class TestNormalizerVulns:
    """Test vulnerability normalization."""

    def test_normalize_qualys_vuln_basic_fields(self, sample_qualys_vulns):
        """Test Qualys vuln field mapping."""
        normalizer = NormalizerTool()
        result = normalizer.execute(
            records=sample_qualys_vulns,
            source_type="qualys_vuln"
        )

        assert result.success
        vuln = result.data[0]
        assert vuln["cve_id"] == "CVE-2024-12345"
        assert vuln["asset_fqdn"] == "web-01.acme.local"
        assert "qualys_vuln" in vuln["sources"]

    def test_normalize_tenable_vuln_basic_fields(self, sample_tenable_vulns):
        """Test Tenable vuln field mapping."""
        normalizer = NormalizerTool()
        result = normalizer.execute(
            records=sample_tenable_vulns,
            source_type="tenable_vuln"
        )

        assert result.success
        vuln = result.data[0]
        assert vuln["cve_id"] == "CVE-2024-12345"
        assert vuln["cvss_score"] == 8.7
        assert vuln["vpr_score"] == 6.2
        assert "tenable_vuln" in vuln["sources"]

    def test_severity_unification_from_cvss(self):
        """Test CVSS to unified severity conversion."""
        normalizer = NormalizerTool()

        test_cases = [
            ({"cvss": "9.5"}, Severity.CRITICAL.value),  # 9+ = Critical
            ({"cvss": "7.5"}, Severity.HIGH.value),       # 7-8.9 = High
            ({"cvss": "5.0"}, Severity.MEDIUM.value),     # 4-6.9 = Medium
            ({"cvss": "2.0"}, Severity.LOW.value),        # 0.1-3.9 = Low
            ({"cvss": "0"}, Severity.INFO.value),         # 0 = Info
        ]

        for cvss_data, expected_severity in test_cases:
            record = {
                "plugin_id": "1",
                "asset_fqdn": "test.local",
                "asset_ip": "1.1.1.1",
                "cve": "CVE-2024-0001",
                "first_seen": "2025-01-01T00:00:00Z",
                "last_seen": "2025-01-01T00:00:00Z",
                "status": "open",
                **cvss_data,
                "vpr": None,
            }
            result = normalizer.execute(records=[record], source_type="tenable_vuln")
            assert result.data[0]["severity"] == expected_severity, f"CVSS {cvss_data} should be {expected_severity}"

    def test_status_unification_open(self, sample_tenable_vulns):
        """Test open status is preserved."""
        normalizer = NormalizerTool()
        result = normalizer.execute(
            records=sample_tenable_vulns,
            source_type="tenable_vuln"
        )

        assert result.data[0]["status"] == VulnStatus.OPEN.value

    def test_status_unification_resolved(self):
        """Test resolved status from closed or resolved_at."""
        normalizer = NormalizerTool()

        # Tenable closed
        record = {
            "plugin_id": "1", "asset_fqdn": "t.local", "asset_ip": "1.1.1.1",
            "cve": "CVE-2024-0001", "cvss": "5.0", "vpr": None,
            "first_seen": "2025-01-01T00:00:00Z", "last_seen": "2025-01-01T00:00:00Z",
            "status": "closed"
        }
        result = normalizer.execute(records=[record], source_type="tenable_vuln")
        assert result.data[0]["status"] == VulnStatus.RESOLVED.value

        # Qualys with resolved_at
        record = {
            "scanner_vuln_id": "Q1", "hostname": "t.local", "ip": "1.1.1.1",
            "cve": "CVE-2024-0002", "severity": "3",
            "detected_at": "2025-01-01T00:00:00Z",
            "resolved_at": "2025-01-02T00:00:00Z"
        }
        result = normalizer.execute(records=[record], source_type="qualys_vuln")
        assert result.data[0]["status"] == VulnStatus.RESOLVED.value

    def test_deterministic_id_generation(self, sample_qualys_vulns):
        """Test that same input produces same ID."""
        normalizer = NormalizerTool()

        result1 = normalizer.execute(records=sample_qualys_vulns, source_type="qualys_vuln")
        result2 = normalizer.execute(records=sample_qualys_vulns, source_type="qualys_vuln")

        assert result1.data[0]["id"] == result2.data[0]["id"]
