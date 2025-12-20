"""
Tests for the provenance tracking system.

Provenance ensures every data value can be traced back to its source,
supporting the "if we can't cite it, we don't serve it" principle.
"""

from datetime import datetime
from uuid import uuid4

import pytest

from agent.provenance import (
    Citation,
    Provenance,
    ProvenanceTracker,
    GroundedExplanation,
    SourceType,
    TransformationType,
)


class TestCitation:
    """Tests for Citation data class."""

    def test_citation_creation(self):
        """Test creating a citation with all fields."""
        citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="assets_qualys.csv",
            record_id="row_1",
            field_name="fqdn",
            value="web-01.acme.local",
            row_number=1,
        )

        assert citation.source_type == SourceType.CSV_FILE
        assert citation.source_name == "assets_qualys.csv"
        assert citation.record_id == "row_1"
        assert citation.field_name == "fqdn"
        assert citation.value == "web-01.acme.local"
        assert citation.row_number == 1

    def test_citation_format_csv(self):
        """Test citation formatting for CSV sources."""
        citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="vulns_tenable.csv",
            record_id="row_5",
            field_name="cvss",
            value=9.8,
            row_number=5,
        )

        formatted = citation.format()
        assert "vulns_tenable.csv" in formatted
        assert "row_5" in formatted or "5" in formatted

    def test_citation_format_database(self):
        """Test citation formatting for database sources."""
        record_uuid = str(uuid4())
        citation = Citation(
            source_type=SourceType.DATABASE,
            source_name="cmdb_assets",
            record_id=record_uuid,
            field_name="owner_email",
            value="alice@acme.com",
        )

        formatted = citation.format()
        assert "cmdb_assets" in formatted
        assert record_uuid in formatted


class TestProvenance:
    """Tests for Provenance tracking."""

    def test_provenance_creation(self):
        """Test creating provenance for a value."""
        citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="assets_qualys.csv",
            record_id="row_1",
            field_name="fqdn",
            value="web-01.acme.local",
        )

        provenance = Provenance(
            field_name="fqdn",
            current_value="web-01.acme.local",
            original_citation=citation,
            transformation=TransformationType.DIRECT,
            confidence=1.0,
        )

        assert provenance.field_name == "fqdn"
        assert provenance.current_value == "web-01.acme.local"
        assert provenance.transformation == TransformationType.DIRECT
        assert provenance.confidence == 1.0

    def test_provenance_with_transformation(self):
        """Test provenance tracking through transformation."""
        citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="assets_qualys.csv",
            record_id="row_1",
            field_name="severity",
            value="Critical",
        )

        provenance = Provenance(
            field_name="severity",
            current_value=5,  # Transformed from "Critical" to 5
            original_citation=citation,
            transformation=TransformationType.NORMALIZED,
            confidence=1.0,
            transformation_details="Mapped 'Critical' to severity 5",
        )

        assert provenance.current_value == 5
        assert provenance.transformation == TransformationType.NORMALIZED

    def test_provenance_merged_values(self):
        """Test provenance for merged fields."""
        cmdb_citation = Citation(
            source_type=SourceType.DATABASE,
            source_name="cmdb_assets",
            record_id="uuid-123",
            field_name="owner_email",
            value="alice@acme.com",
        )

        qualys_citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="assets_qualys.csv",
            record_id="row_1",
            field_name="owner",
            value="scanner@acme.com",
        )

        provenance = Provenance(
            field_name="owner_email",
            current_value="alice@acme.com",
            original_citation=cmdb_citation,
            transformation=TransformationType.MERGED,
            confidence=0.95,
            competing_values={
                "cmdb": ("alice@acme.com", cmdb_citation),
                "qualys": ("scanner@acme.com", qualys_citation),
            },
            transformation_details="CMDB is authoritative for ownership",
        )

        assert provenance.current_value == "alice@acme.com"
        assert provenance.transformation == TransformationType.MERGED
        assert len(provenance.competing_values) == 2
        assert provenance.confidence == 0.95


class TestProvenanceTracker:
    """Tests for ProvenanceTracker."""

    def test_tracker_initialization(self):
        """Test tracker initialization."""
        tracker = ProvenanceTracker()
        assert tracker.run_id is not None
        assert tracker.start_time is not None

    def test_create_citation(self):
        """Test creating citations through tracker."""
        tracker = ProvenanceTracker()

        citation = tracker.create_citation(
            source_type=SourceType.CSV_FILE,
            source_name="vulns_qualys.csv",
            record_id="row_10",
            field_name="cve",
            value="CVE-2024-12345",
        )

        assert citation.source_type == SourceType.CSV_FILE
        assert citation.value == "CVE-2024-12345"

    def test_track_value(self):
        """Test tracking a value through the tracker."""
        tracker = ProvenanceTracker()

        citation = tracker.create_citation(
            source_type=SourceType.DATABASE,
            source_name="cmdb_assets",
            record_id="uuid-456",
            field_name="business_unit",
            value="ENG",
        )

        provenance = tracker.track_value(
            field_name="business_unit",
            value="ENG",
            citation=citation,
            transformation=TransformationType.DIRECT,
        )

        assert provenance.field_name == "business_unit"
        assert provenance.current_value == "ENG"

    def test_create_computed_provenance(self):
        """Test provenance for computed/derived values."""
        tracker = ProvenanceTracker()

        input_citations = [
            Citation(
                source_type=SourceType.DERIVED,
                source_name="severity_input",
                record_id="formula",
                field_name="severity",
                value=5,
            ),
            Citation(
                source_type=SourceType.DERIVED,
                source_name="age_input",
                record_id="formula",
                field_name="age_days",
                value=30,
            ),
        ]

        provenance = tracker.create_computed_provenance(
            value=85.0,
            formula="criticality = (severity * 10) + (age_days / 2) + base",
            input_citations=input_citations,
            confidence=1.0,
        )

        assert provenance.current_value == 85.0
        assert provenance.transformation == TransformationType.COMPUTED
        assert "formula" in provenance.transformation_details.lower()

    def test_create_inferred_provenance(self):
        """Test provenance for inferred values."""
        tracker = ProvenanceTracker()

        provenance = tracker.create_inferred_provenance(
            value="ENG",
            inference_method="prefix_pattern_web",
            supporting_citations=[],
            confidence=0.75,
        )

        assert provenance.current_value == "ENG"
        assert provenance.transformation == TransformationType.INFERRED
        assert provenance.confidence == 0.75
        assert provenance.confidence < 1.0  # Inferences should have lower confidence


class TestGroundedExplanation:
    """Tests for grounded explanations."""

    def test_explanation_creation(self):
        """Test creating a grounded explanation."""
        cmdb_citation = Citation(
            source_type=SourceType.DATABASE,
            source_name="cmdb_assets",
            record_id="uuid-789",
            field_name="owner_email",
            value="alice@acme.com",
        )

        qualys_citation = Citation(
            source_type=SourceType.CSV_FILE,
            source_name="assets_qualys.csv",
            record_id="row_1",
            field_name="owner",
            value="scanner@acme.com",
        )

        explanation = GroundedExplanation(
            decision_type="merge",
            field="owner_email",
            chosen_value="alice@acme.com",
            chosen_source="cmdb",
            rule_applied="CMDB is authoritative for ownership",
            policy_reference="config/agent_manifest.yaml:merge_rules.assets.owner_email",
            confidence=0.95,
            citations={
                "cmdb": cmdb_citation,
                "qualys": qualys_citation,
            },
        )

        assert explanation.decision_type == "merge"
        assert explanation.chosen_value == "alice@acme.com"
        assert explanation.rule_applied == "CMDB is authoritative for ownership"
        assert len(explanation.citations) == 2

    def test_explanation_format(self):
        """Test explanation formatting."""
        explanation = GroundedExplanation(
            decision_type="merge",
            field="severity",
            chosen_value=5,
            chosen_source="tenable",
            rule_applied="Take maximum for security",
            policy_reference="config/agent_manifest.yaml:merge_rules.vulnerabilities.severity",
            confidence=0.9,
            citations={
                "qualys": Citation(
                    source_type=SourceType.CSV_FILE,
                    source_name="vulns_qualys.csv",
                    record_id="row_1",
                    field_name="severity",
                    value=4,
                ),
                "tenable": Citation(
                    source_type=SourceType.CSV_FILE,
                    source_name="vulns_tenable.csv",
                    record_id="row_1",
                    field_name="severity",
                    value=5,
                ),
            },
        )

        formatted = explanation.format()
        assert "severity" in formatted.lower()
        assert "5" in formatted
        assert "maximum" in formatted.lower() or "tenable" in formatted.lower()

    def test_explanation_is_deterministic(self):
        """Test that explanations are deterministic (same inputs = same output)."""
        def create_explanation():
            return GroundedExplanation(
                decision_type="merge",
                field="business_unit",
                chosen_value="ENG",
                chosen_source="cmdb",
                rule_applied="CMDB is authoritative",
                policy_reference="policy:1",
                confidence=1.0,
                citations={},
            )

        exp1 = create_explanation()
        exp2 = create_explanation()

        # Same inputs should produce identical explanations
        assert exp1.format() == exp2.format()


class TestProvenanceIntegration:
    """Integration tests for provenance tracking."""

    def test_full_provenance_chain(self):
        """Test tracking provenance through a full transformation chain."""
        tracker = ProvenanceTracker()

        # 1. Original value from CSV
        csv_citation = tracker.create_citation(
            source_type=SourceType.CSV_FILE,
            source_name="vulns_tenable.csv",
            record_id="row_1",
            field_name="cvss",
            value=9.8,
        )

        # 2. Track the original value
        cvss_provenance = tracker.track_value(
            field_name="cvss",
            value=9.8,
            citation=csv_citation,
            transformation=TransformationType.DIRECT,
        )

        # 3. Compute derived severity
        severity_provenance = tracker.create_computed_provenance(
            value=5,
            formula="CVSS 9.0-10.0 -> Severity 5",
            input_citations=[csv_citation],
            confidence=1.0,
        )

        # Verify chain
        assert cvss_provenance.confidence == 1.0
        assert severity_provenance.current_value == 5
        assert severity_provenance.transformation == TransformationType.COMPUTED

    def test_provenance_confidence_propagation(self):
        """Test that confidence degrades appropriately through transformations."""
        tracker = ProvenanceTracker()

        # Direct citation: 100% confidence
        direct = tracker.create_citation(
            source_type=SourceType.DATABASE,
            source_name="cmdb",
            record_id="id-1",
            field_name="owner",
            value="alice@acme.com",
        )
        direct_prov = tracker.track_value(
            field_name="owner",
            value="alice@acme.com",
            citation=direct,
            transformation=TransformationType.DIRECT,
        )
        assert direct_prov.confidence == 1.0

        # Inferred value: lower confidence
        inferred_prov = tracker.create_inferred_provenance(
            value="ENG",
            inference_method="hostname_pattern",
            supporting_citations=[],
            confidence=0.75,
        )
        assert inferred_prov.confidence < 1.0
        assert inferred_prov.confidence == 0.75
