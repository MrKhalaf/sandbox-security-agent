"""
Tests for the four-layer guardrails system.

The guardrails ensure data integrity at every stage:
1. Input Sanitization - validate and clean incoming data
2. Relevance Filter - ensure data matches expected schemas
3. Source Validation - cross-check against authoritative sources
4. Output Validation - verify all outputs have provenance
"""

from datetime import datetime, timedelta
from uuid import uuid4

import pytest

from agent.guardrails import (
    InputSanitizer,
    RelevanceFilter,
    SourceValidator,
    OutputValidator,
    GuardrailOrchestrator,
    ValidationResult,
    ValidationReport,
)


class TestInputSanitizer:
    """Tests for Layer 1: Input Sanitization."""

    @pytest.fixture
    def sanitizer(self):
        return InputSanitizer()

    def test_validate_valid_asset(self, sanitizer):
        """Test validation of a well-formed asset record."""
        record = {
            "fqdn": "web-01.acme.local",
            "ip": "10.0.1.1",
            "os": "Ubuntu 22.04",
            "owner": "alice@acme.com",
            "last_seen": "2024-01-15",
        }

        result = sanitizer.validate_asset(record)
        assert result.valid is True
        assert len(result.issues) == 0

    def test_validate_asset_missing_required_field(self, sanitizer):
        """Test validation catches missing required fields."""
        record = {
            "ip": "10.0.1.1",
            "os": "Ubuntu 22.04",
            # Missing fqdn
        }

        result = sanitizer.validate_asset(record)
        assert result.valid is False
        assert any("fqdn" in issue.lower() for issue in result.issues)

    def test_validate_asset_invalid_ip(self, sanitizer):
        """Test validation catches invalid IP addresses."""
        record = {
            "fqdn": "web-01.acme.local",
            "ip": "not.an.ip.address",
            "os": "Ubuntu 22.04",
        }

        result = sanitizer.validate_asset(record)
        # Should either reject or warn about invalid IP
        assert not result.valid or len(result.warnings) > 0

    def test_validate_valid_vulnerability(self, sanitizer):
        """Test validation of a well-formed vulnerability record."""
        record = {
            "cve": "CVE-2024-12345",
            "asset_fqdn": "web-01.acme.local",
            "severity": 5,
            "status": "open",
            "first_detected": "2024-01-10",
        }

        result = sanitizer.validate_vulnerability(record)
        assert result.valid is True

    def test_validate_vulnerability_invalid_cve_format(self, sanitizer):
        """Test validation catches malformed CVE IDs."""
        record = {
            "cve": "not-a-cve",
            "asset_fqdn": "web-01.acme.local",
            "severity": 5,
        }

        result = sanitizer.validate_vulnerability(record)
        assert result.valid is False
        assert any("cve" in issue.lower() for issue in result.issues)

    def test_validate_vulnerability_invalid_severity(self, sanitizer):
        """Test validation catches out-of-range severity."""
        record = {
            "cve": "CVE-2024-12345",
            "asset_fqdn": "web-01.acme.local",
            "severity": 10,  # Should be 1-5
        }

        result = sanitizer.validate_vulnerability(record)
        # Should either reject or flag warning
        assert not result.valid or len(result.warnings) > 0

    def test_sanitize_removes_dangerous_characters(self, sanitizer):
        """Test that sanitization removes potentially dangerous input."""
        record = {
            "fqdn": "web-01<script>alert('xss')</script>.acme.local",
            "owner": "alice@acme.com; DROP TABLE assets;",
        }

        sanitized = sanitizer.sanitize_record(record)

        # Should strip or escape dangerous content
        assert "<script>" not in sanitized.get("fqdn", "")
        assert "DROP TABLE" not in sanitized.get("owner", "")

    def test_sanitize_normalizes_encoding(self, sanitizer):
        """Test that sanitization handles encoding issues."""
        record = {
            "fqdn": "web-01.acme.local",
            "description": "Test\x00with\x00null\x00bytes",
        }

        sanitized = sanitizer.sanitize_record(record)

        # Should remove or replace null bytes
        assert "\x00" not in sanitized.get("description", "")


class TestRelevanceFilter:
    """Tests for Layer 2: Relevance Filter."""

    @pytest.fixture
    def filter(self):
        return RelevanceFilter()

    def test_filter_valid_qualys_asset(self, filter):
        """Test that valid Qualys asset schema passes."""
        record = {
            "fqdn": "web-01.acme.local",
            "ip_address": "10.0.1.1",
            "operating_system": "Ubuntu 22.04",
            "owner_email": "alice@acme.com",
            "last_scan_date": "2024-01-15",
        }

        result = filter.check_schema_match(record, "qualys_asset")
        assert result.valid is True

    def test_filter_flags_unknown_fields(self, filter):
        """Test that unexpected fields are flagged for review."""
        record = {
            "fqdn": "web-01.acme.local",
            "ip_address": "10.0.1.1",
            "unknown_field_xyz": "some value",
            "another_unknown": 12345,
        }

        result = filter.check_schema_match(record, "qualys_asset")

        # Should flag unknown fields
        assert len(result.unknown_fields) > 0
        assert "unknown_field_xyz" in result.unknown_fields

    def test_filter_requires_explicit_mapping(self, filter):
        """Test that new source types require explicit mapping config."""
        record = {
            "hostname": "web-01",
            "vuln_id": "12345",
            "risk_score": 85.5,
        }

        result = filter.check_schema_match(record, "unknown_scanner")

        # Unknown source types should require manual mapping
        assert not result.valid or result.requires_mapping

    def test_filter_detects_schema_drift(self, filter):
        """Test detection of schema changes in known sources."""
        # Expected Qualys fields
        expected_record = {
            "fqdn": "web-01.acme.local",
            "ip_address": "10.0.1.1",
            "operating_system": "Ubuntu 22.04",
        }

        # Record with renamed field (schema drift)
        drifted_record = {
            "fully_qualified_domain_name": "web-01.acme.local",  # Renamed!
            "ip_address": "10.0.1.1",
            "os_type": "Ubuntu 22.04",  # Renamed!
        }

        expected_result = filter.check_schema_match(expected_record, "qualys_asset")
        drifted_result = filter.check_schema_match(drifted_record, "qualys_asset")

        # Expected should pass, drifted should fail or warn
        assert expected_result.valid
        assert not drifted_result.valid or len(drifted_result.warnings) > 0


class TestSourceValidator:
    """Tests for Layer 3: Source Validation."""

    @pytest.fixture
    def validator(self):
        # Initialize with some known CVEs and assets
        known_cves = {"CVE-2024-12345", "CVE-2023-99999", "CVE-2022-5678"}
        known_assets = {"web-01.acme.local", "db-01.acme.local", "win-01.acme.local"}
        return SourceValidator(known_cves=known_cves, known_assets=known_assets)

    def test_validate_known_cve(self, validator):
        """Test validation of known CVE passes."""
        result = validator.validate_cve("CVE-2024-12345")
        assert result.valid is True
        assert result.verified_source is not None

    def test_validate_unknown_cve(self, validator):
        """Test that unknown CVEs are flagged."""
        result = validator.validate_cve("CVE-9999-99999")
        assert result.valid is False
        assert "not found" in result.message.lower() or "unknown" in result.message.lower()

    def test_validate_known_asset(self, validator):
        """Test validation of known asset passes."""
        result = validator.validate_asset_exists("web-01.acme.local")
        assert result.valid is True

    def test_validate_unknown_asset(self, validator):
        """Test that unknown assets are flagged as potential shadow IT."""
        result = validator.validate_asset_exists("unknown-server.acme.local")
        assert result.valid is False
        assert "shadow" in result.message.lower() or "not in cmdb" in result.message.lower()

    def test_cross_validate_vulnerability(self, validator):
        """Test cross-validation of vulnerability against multiple sources."""
        vuln = {
            "cve": "CVE-2024-12345",
            "asset_fqdn": "web-01.acme.local",
            "severity": 5,
        }

        result = validator.cross_validate_vulnerability(vuln)

        # Both CVE and asset should be verified
        assert result.cve_valid is True
        assert result.asset_valid is True

    def test_cross_validate_flags_discrepancies(self, validator):
        """Test that discrepancies between sources are flagged."""
        vuln = {
            "cve": "CVE-2024-12345",
            "asset_fqdn": "unknown-server.acme.local",  # Not in CMDB
            "severity": 5,
        }

        result = validator.cross_validate_vulnerability(vuln)

        # CVE valid but asset unknown
        assert result.cve_valid is True
        assert result.asset_valid is False
        assert len(result.discrepancies) > 0


class TestOutputValidator:
    """Tests for Layer 4: Output Validation."""

    @pytest.fixture
    def validator(self):
        return OutputValidator()

    def test_validate_output_with_provenance(self, validator):
        """Test that outputs with full provenance pass validation."""
        output = {
            "field": "owner_email",
            "value": "alice@acme.com",
            "provenance": {
                "source": "cmdb_assets",
                "record_id": "uuid-123",
                "confidence": 1.0,
            },
        }

        result = validator.validate_output(output)
        assert result.valid is True

    def test_reject_output_without_provenance(self, validator):
        """Test that outputs without provenance are rejected."""
        output = {
            "field": "owner_email",
            "value": "alice@acme.com",
            # Missing provenance
        }

        result = validator.validate_output(output)
        assert result.valid is False
        assert "provenance" in result.message.lower()

    def test_validate_summary_metrics(self, validator):
        """Test validation of summary statistics."""
        summary = {
            "total_assets": 8,
            "total_vulnerabilities": 10,
            "critical_count": 3,
        }

        # Provide actual counts for verification
        actual_counts = {
            "assets": 8,
            "vulnerabilities": 10,
            "critical": 3,
        }

        result = validator.validate_summary(summary, actual_counts)
        assert result.valid is True

    def test_reject_summary_with_wrong_counts(self, validator):
        """Test that summaries with incorrect counts are rejected."""
        summary = {
            "total_assets": 100,  # Wrong!
            "total_vulnerabilities": 10,
            "critical_count": 3,
        }

        actual_counts = {
            "assets": 8,
            "vulnerabilities": 10,
            "critical": 3,
        }

        result = validator.validate_summary(summary, actual_counts)
        assert result.valid is False
        assert "mismatch" in result.message.lower() or "incorrect" in result.message.lower()

    def test_validate_all_fields_have_provenance(self, validator):
        """Test that all output fields are checked for provenance."""
        merged_record = {
            "fqdn": "web-01.acme.local",
            "fqdn_provenance": {"source": "cmdb", "confidence": 1.0},
            "owner_email": "alice@acme.com",
            # Missing owner_email_provenance!
        }

        result = validator.validate_record_provenance(merged_record)
        assert result.valid is False
        assert "owner_email" in str(result.missing_provenance)


class TestGuardrailOrchestrator:
    """Integration tests for the full guardrail pipeline."""

    @pytest.fixture
    def orchestrator(self):
        return GuardrailOrchestrator()

    def test_full_validation_pipeline_valid_data(self, orchestrator):
        """Test that valid data passes all four layers."""
        asset = {
            "fqdn": "web-01.acme.local",
            "ip": "10.0.1.1",
            "os": "Ubuntu 22.04",
            "owner": "alice@acme.com",
            "business_unit": "ENG",
        }

        report = orchestrator.validate_asset(asset, source="qualys")

        assert report.passed_all_layers is True
        assert report.layer1_passed is True
        assert report.layer2_passed is True

    def test_full_validation_pipeline_invalid_data(self, orchestrator):
        """Test that invalid data is caught."""
        asset = {
            # Missing required fqdn
            "ip": "not-an-ip",
            "os": "Ubuntu 22.04",
        }

        report = orchestrator.validate_asset(asset, source="qualys")

        assert report.passed_all_layers is False
        assert len(report.issues) > 0

    def test_validation_report_is_comprehensive(self, orchestrator):
        """Test that validation report includes all layer results."""
        asset = {
            "fqdn": "web-01.acme.local",
            "ip": "10.0.1.1",
            "os": "Ubuntu 22.04",
        }

        report = orchestrator.validate_asset(asset, source="qualys")

        # Report should include results from each layer
        assert hasattr(report, "layer1_passed")
        assert hasattr(report, "layer2_passed")
        assert hasattr(report, "layer3_passed")
        assert hasattr(report, "layer4_passed")
        assert hasattr(report, "issues")
        assert hasattr(report, "warnings")


class TestValidationResult:
    """Tests for ValidationResult data structure."""

    def test_result_creation(self):
        """Test creating a validation result."""
        result = ValidationResult(
            valid=True,
            layer="input_sanitization",
            issues=[],
            warnings=[],
        )

        assert result.valid is True
        assert result.layer == "input_sanitization"

    def test_result_with_issues(self):
        """Test validation result with issues."""
        result = ValidationResult(
            valid=False,
            layer="source_validation",
            issues=["CVE-9999-99999 not found in known databases"],
            warnings=["Asset last seen 90 days ago"],
        )

        assert result.valid is False
        assert len(result.issues) == 1
        assert len(result.warnings) == 1

    def test_result_aggregation(self):
        """Test aggregating multiple validation results."""
        results = [
            ValidationResult(valid=True, layer="layer1", issues=[], warnings=[]),
            ValidationResult(valid=True, layer="layer2", issues=[], warnings=["minor issue"]),
            ValidationResult(valid=False, layer="layer3", issues=["major issue"], warnings=[]),
        ]

        report = ValidationReport.from_results(results)

        assert report.passed_all_layers is False  # One layer failed
        assert len(report.all_warnings) == 1
        assert len(report.all_issues) == 1
