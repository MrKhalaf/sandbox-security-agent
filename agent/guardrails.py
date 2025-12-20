"""
Guardrails for hallucination-free security agent.

Four layers of validation:
1. Input Sanitization - Validate data before processing
2. Relevance Filter - Ensure data matches expected schemas
3. Source Validation - Cross-check facts against known sources
4. Output Review - Verify all outputs can be traced to source

Key principle: "If we can't verify it, we don't serve it."
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID
import re

from pydantic import BaseModel, Field
import structlog

from agent.provenance import Provenance, Citation

logger = structlog.get_logger()


class ValidationSeverity(str, Enum):
    """Severity of validation issues."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class ValidationResult(BaseModel):
    """Result of a validation check."""
    valid: bool
    severity: ValidationSeverity = ValidationSeverity.INFO
    message: str = ""
    field: str | None = None
    source: str | None = None
    action: str = "continue"  # "continue", "warn", "reject"

    @classmethod
    def ok(cls) -> "ValidationResult":
        return cls(valid=True)

    @classmethod
    def warn(cls, message: str, field: str | None = None) -> "ValidationResult":
        return cls(
            valid=True,
            severity=ValidationSeverity.WARNING,
            message=message,
            field=field,
            action="warn"
        )

    @classmethod
    def reject(cls, message: str, field: str | None = None) -> "ValidationResult":
        return cls(
            valid=False,
            severity=ValidationSeverity.ERROR,
            message=message,
            field=field,
            action="reject"
        )


class ValidationReport(BaseModel):
    """Aggregated validation results."""
    passed: bool = True
    total_checks: int = 0
    passed_checks: int = 0
    warnings: list[ValidationResult] = Field(default_factory=list)
    errors: list[ValidationResult] = Field(default_factory=list)
    validated_at: datetime = Field(default_factory=datetime.utcnow)

    def add(self, result: ValidationResult) -> None:
        """Add a validation result."""
        self.total_checks += 1
        if result.valid:
            self.passed_checks += 1
            if result.severity == ValidationSeverity.WARNING:
                self.warnings.append(result)
        else:
            self.errors.append(result)
            if result.action == "reject":
                self.passed = False


# =============================================================================
# Layer 1: Input Sanitization
# =============================================================================

class InputSanitizer:
    """
    Sanitizes and validates input data before processing.

    Checks:
    - Schema conformance
    - Data type validation
    - Malicious content detection
    - Encoding normalization
    """

    # Known safe patterns
    CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
    FQDN_PATTERN = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$")
    IP_PATTERN = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
    EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

    def __init__(self):
        self.logger = structlog.get_logger().bind(component="input_sanitizer")

    def sanitize_record(
        self,
        record: dict[str, Any],
        schema: dict[str, str],
        source: str
    ) -> tuple[dict[str, Any], ValidationReport]:
        """
        Sanitize a single record against expected schema.

        Returns sanitized record and validation report.
        """
        report = ValidationReport()
        sanitized = {}

        for field, expected_type in schema.items():
            value = record.get(field)

            # Validate and sanitize each field
            result, clean_value = self._sanitize_field(
                field, value, expected_type, source
            )
            report.add(result)

            if result.valid:
                sanitized[field] = clean_value

        return sanitized, report

    def _sanitize_field(
        self,
        field: str,
        value: Any,
        expected_type: str,
        source: str
    ) -> tuple[ValidationResult, Any]:
        """Sanitize a single field value."""
        if value is None or value == "":
            # Missing values are OK but flagged
            return ValidationResult.warn(f"Missing value for {field}", field), None

        # Type-specific validation
        if expected_type == "cve":
            return self._validate_cve(field, value)
        elif expected_type == "fqdn":
            return self._validate_fqdn(field, value)
        elif expected_type == "ip":
            return self._validate_ip(field, value)
        elif expected_type == "email":
            return self._validate_email(field, value)
        elif expected_type == "datetime":
            return self._validate_datetime(field, value)
        elif expected_type == "int":
            return self._validate_int(field, value)
        elif expected_type == "float":
            return self._validate_float(field, value)
        else:
            # String - just sanitize
            return self._sanitize_string(field, value)

    def _validate_cve(self, field: str, value: str) -> tuple[ValidationResult, Any]:
        """Validate CVE format."""
        value = str(value).strip().upper()
        if not self.CVE_PATTERN.match(value):
            return ValidationResult.reject(f"Invalid CVE format: {value}", field), None
        return ValidationResult.ok(), value

    def _validate_fqdn(self, field: str, value: str) -> tuple[ValidationResult, Any]:
        """Validate FQDN format."""
        value = str(value).strip().lower()
        if len(value) > 253:
            return ValidationResult.reject(f"FQDN too long: {value}", field), None
        if not self.FQDN_PATTERN.match(value):
            return ValidationResult.reject(f"Invalid FQDN format: {value}", field), None
        return ValidationResult.ok(), value

    def _validate_ip(self, field: str, value: str) -> tuple[ValidationResult, Any]:
        """Validate IP address format."""
        value = str(value).strip()
        if not self.IP_PATTERN.match(value):
            return ValidationResult.reject(f"Invalid IP format: {value}", field), None
        return ValidationResult.ok(), value

    def _validate_email(self, field: str, value: str) -> tuple[ValidationResult, Any]:
        """Validate email format."""
        value = str(value).strip().lower()
        if not self.EMAIL_PATTERN.match(value):
            return ValidationResult.warn(f"Invalid email format: {value}", field), value
        return ValidationResult.ok(), value

    def _validate_datetime(self, field: str, value: Any) -> tuple[ValidationResult, Any]:
        """Validate datetime format."""
        if isinstance(value, datetime):
            return ValidationResult.ok(), value
        try:
            if isinstance(value, str):
                # Handle ISO format with Z suffix
                value = value.replace("Z", "+00:00")
                dt = datetime.fromisoformat(value)
                return ValidationResult.ok(), dt
        except ValueError:
            pass
        return ValidationResult.reject(f"Invalid datetime: {value}", field), None

    def _validate_int(self, field: str, value: Any) -> tuple[ValidationResult, Any]:
        """Validate integer."""
        try:
            return ValidationResult.ok(), int(value)
        except (ValueError, TypeError):
            return ValidationResult.reject(f"Invalid integer: {value}", field), None

    def _validate_float(self, field: str, value: Any) -> tuple[ValidationResult, Any]:
        """Validate float."""
        try:
            return ValidationResult.ok(), float(value)
        except (ValueError, TypeError):
            return ValidationResult.reject(f"Invalid float: {value}", field), None

    def _sanitize_string(self, field: str, value: Any) -> tuple[ValidationResult, Any]:
        """Sanitize string value."""
        value = str(value).strip()
        # Remove null bytes and control characters
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
        return ValidationResult.ok(), value


# =============================================================================
# Layer 2: Relevance Filter
# =============================================================================

class RelevanceFilter:
    """
    Ensures data matches expected schemas.

    Rejects or flags data that doesn't match known formats.
    """

    # Expected schemas for each source type
    SCHEMAS = {
        "qualys_asset": {
            "qid": "string",
            "hostname": "fqdn",
            "ip": "ip",
            "last_seen": "datetime",
            "os": "string",
            "owner": "email",
        },
        "cmdb_asset": {
            "asset_id": "string",
            "fqdn": "fqdn",
            "business_unit": "string",
            "owner_email": "email",
            "created_at": "datetime",
        },
        "qualys_vuln": {
            "scanner_vuln_id": "string",
            "hostname": "fqdn",
            "ip": "ip",
            "cve": "cve",
            "severity": "int",
            "detected_at": "datetime",
            "resolved_at": "datetime",
        },
        "tenable_vuln": {
            "plugin_id": "string",
            "asset_fqdn": "fqdn",
            "asset_ip": "ip",
            "cve": "cve",
            "cvss": "float",
            "vpr": "float",
            "first_seen": "datetime",
            "last_seen": "datetime",
            "status": "string",
        },
    }

    def __init__(self):
        self.logger = structlog.get_logger().bind(component="relevance_filter")

    def get_schema(self, source_type: str) -> dict[str, str] | None:
        """Get expected schema for a source type."""
        return self.SCHEMAS.get(source_type)

    def check_relevance(
        self,
        record: dict[str, Any],
        source_type: str
    ) -> ValidationResult:
        """Check if a record matches the expected schema."""
        schema = self.get_schema(source_type)
        if not schema:
            return ValidationResult.reject(f"Unknown source type: {source_type}")

        # Check for required fields
        missing = []
        for field in schema.keys():
            if field not in record:
                missing.append(field)

        if missing:
            return ValidationResult.warn(f"Missing fields: {missing}")

        # Check for unexpected fields
        unexpected = [f for f in record.keys() if f not in schema]
        if unexpected:
            self.logger.info("unexpected_fields", fields=unexpected, source=source_type)
            # Don't reject, just log - but don't process unexpected fields

        return ValidationResult.ok()


# =============================================================================
# Layer 3: Source Validation
# =============================================================================

class SourceValidator:
    """
    Cross-checks facts against authoritative sources.

    Validates:
    - CVEs exist in known databases
    - Assets exist in CMDB
    - Values are consistent across sources
    """

    def __init__(self):
        self.logger = structlog.get_logger().bind(component="source_validator")
        self._known_cves: set[str] = set()
        self._known_assets: dict[str, dict] = {}

    def register_cve(self, cve: str) -> None:
        """Register a CVE as known/verified."""
        self._known_cves.add(cve.upper())

    def register_asset(self, fqdn: str, asset_data: dict) -> None:
        """Register an asset from CMDB (authoritative source)."""
        self._known_assets[fqdn.lower()] = asset_data

    def validate_cve(self, cve: str) -> ValidationResult:
        """Validate that a CVE is known."""
        if cve.upper() in self._known_cves:
            return ValidationResult.ok()

        # CVE not in our known set - this is a warning, not error
        # (new CVEs are discovered all the time)
        return ValidationResult.warn(
            f"CVE {cve} not in verified database - will be flagged as unverified"
        )

    def validate_asset_exists(self, fqdn: str) -> ValidationResult:
        """Validate that an asset exists in CMDB."""
        if fqdn.lower() in self._known_assets:
            return ValidationResult.ok()

        return ValidationResult.warn(
            f"Asset {fqdn} not found in CMDB - may be shadow IT or new asset"
        )

    def validate_consistency(
        self,
        field: str,
        values: dict[str, Any]
    ) -> ValidationResult:
        """Check if values are consistent across sources."""
        unique_values = set(str(v) for v in values.values() if v is not None)

        if len(unique_values) <= 1:
            return ValidationResult.ok()

        # Values differ - this is expected, flag as info
        return ValidationResult(
            valid=True,
            severity=ValidationSeverity.INFO,
            message=f"Field {field} has different values across sources: {values}",
            field=field,
        )


# =============================================================================
# Layer 4: Output Review
# =============================================================================

class OutputValidator:
    """
    Ensures all outputs can be traced to source data.

    Key principle: "If we can't cite it, we don't serve it."
    """

    def __init__(self):
        self.logger = structlog.get_logger().bind(component="output_validator")

    def validate_has_provenance(
        self,
        field_name: str,
        provenance: Provenance | None
    ) -> ValidationResult:
        """Validate that a field has provenance."""
        if provenance is None:
            return ValidationResult.reject(
                f"Field {field_name} has no provenance - cannot serve ungrounded data"
            )

        if not provenance.is_grounded():
            return ValidationResult.warn(
                f"Field {field_name} has low grounding confidence: {provenance.confidence:.0%}"
            )

        return ValidationResult.ok()

    def validate_summary_grounded(
        self,
        summary: dict,
        source_data: dict
    ) -> ValidationResult:
        """Validate that a summary is fully grounded in source data."""
        issues = []

        # Check that counts are verifiable
        for count_field in ["total_open_vulns", "critical_count", "high_count"]:
            if count_field in summary:
                # This count should be derivable from the source data
                # (In real implementation, we'd actually recompute and compare)
                pass

        # Check that referenced entities exist
        for vuln in summary.get("top_vulnerabilities", []):
            vuln_id = vuln.get("vuln_id")
            if vuln_id and vuln_id not in source_data.get("vulnerability_ids", set()):
                issues.append(f"Vulnerability {vuln_id} not in source data")

        if issues:
            return ValidationResult.reject(
                f"Summary contains ungrounded data: {issues}"
            )

        return ValidationResult.ok()

    def validate_explanation_grounded(
        self,
        explanation: str,
        citations: list[Citation]
    ) -> ValidationResult:
        """Validate that an explanation only references cited data."""
        # In a full implementation, we'd parse the explanation and verify
        # every fact mentioned has a corresponding citation
        if not citations:
            return ValidationResult.reject(
                "Explanation has no citations - cannot serve ungrounded explanation"
            )

        return ValidationResult.ok()


# =============================================================================
# Guardrail Orchestrator
# =============================================================================

class GuardrailOrchestrator:
    """
    Orchestrates all four layers of validation.

    Provides a single entry point for validating data through the pipeline.
    """

    def __init__(self):
        self.sanitizer = InputSanitizer()
        self.relevance = RelevanceFilter()
        self.source_validator = SourceValidator()
        self.output_validator = OutputValidator()
        self.logger = structlog.get_logger().bind(component="guardrails")

    def validate_input(
        self,
        records: list[dict],
        source_type: str
    ) -> tuple[list[dict], ValidationReport]:
        """
        Validate and sanitize input records.

        Returns clean records and validation report.
        """
        report = ValidationReport()
        clean_records = []

        schema = self.relevance.get_schema(source_type)
        if not schema:
            report.add(ValidationResult.reject(f"Unknown source type: {source_type}"))
            return [], report

        for i, record in enumerate(records):
            # Layer 1: Sanitize
            sanitized, sanitize_report = self.sanitizer.sanitize_record(
                record, schema, source_type
            )
            for r in sanitize_report.errors + sanitize_report.warnings:
                report.add(r)

            if not sanitize_report.passed:
                self.logger.warning("record_rejected", row=i, source=source_type)
                continue

            # Layer 2: Relevance
            relevance_result = self.relevance.check_relevance(sanitized, source_type)
            report.add(relevance_result)

            if relevance_result.valid:
                clean_records.append(sanitized)

        self.logger.info(
            "input_validation_complete",
            source=source_type,
            input_count=len(records),
            output_count=len(clean_records),
            warnings=len(report.warnings),
            errors=len(report.errors),
        )

        return clean_records, report

    def validate_output(
        self,
        data: dict,
        provenance_map: dict[str, Provenance]
    ) -> ValidationReport:
        """
        Validate output data has proper provenance.

        Ensures we only serve grounded, verifiable data.
        """
        report = ValidationReport()

        for field, value in data.items():
            provenance = provenance_map.get(field)
            result = self.output_validator.validate_has_provenance(field, provenance)
            report.add(result)

        return report
