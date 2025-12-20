"""
Provenance tracking for hallucination-free security agent.

Every data value must be traceable to its source. This module provides
the infrastructure to track data lineage through the entire pipeline.

Key principle: "If we can't cite it, we don't serve it."
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class SourceType(str, Enum):
    """Types of data sources."""
    CSV = "csv"
    DATABASE = "database"
    DERIVED = "derived"
    MERGED = "merged"
    INFERRED = "inferred"  # From statistical baseline, not LLM


class TransformationType(str, Enum):
    """Types of data transformations."""
    DIRECT = "direct"  # Value copied as-is
    NORMALIZED = "normalized"  # Value format changed
    CONVERTED = "converted"  # Value type changed (e.g., severity scale)
    COMPUTED = "computed"  # Value calculated from formula
    MERGED = "merged"  # Value chosen from multiple sources
    INFERRED = "inferred"  # Value inferred from patterns


class Citation(BaseModel):
    """
    A citation to source data.

    This is the atomic unit of provenance - it points to exactly
    where a value came from.
    """
    source_type: SourceType
    source_name: str  # e.g., "assets_qualys.csv", "cmdb_assets"
    record_id: str  # Row number, primary key, etc.
    field_name: str  # Original field name
    value: Any  # The original value
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    def __str__(self) -> str:
        """Human-readable citation."""
        return f"{self.source_name}:{self.record_id}.{self.field_name}"

    def to_reference(self) -> str:
        """Short reference for logs."""
        return f"[{self.source_name}:{self.record_id}]"


class Provenance(BaseModel):
    """
    Complete provenance for a data value.

    Tracks where a value came from, how it was transformed,
    and what other values were considered.
    """
    provenance_id: UUID = Field(default_factory=uuid4)

    # The final value
    value: Any
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)

    # Primary source
    primary_citation: Citation

    # Transformation applied
    transformation: TransformationType = TransformationType.DIRECT
    transformation_rule: str | None = None  # e.g., "policy:merge_rules.owner_email"
    transformation_formula: str | None = None  # For computed values

    # Other sources considered (for merges)
    alternative_citations: list[Citation] = Field(default_factory=list)

    # Why alternatives weren't chosen
    rejection_reasons: dict[str, str] = Field(default_factory=dict)  # source -> reason

    # Audit trail
    created_at: datetime = Field(default_factory=datetime.utcnow)
    pipeline_run_id: UUID | None = None

    def explain(self) -> str:
        """Generate a grounded explanation of this value's provenance."""
        parts = [f"Value: {self.value}"]
        parts.append(f"Source: {self.primary_citation}")
        parts.append(f"Confidence: {self.confidence:.0%}")

        if self.transformation != TransformationType.DIRECT:
            parts.append(f"Transformation: {self.transformation.value}")
            if self.transformation_rule:
                parts.append(f"Rule: {self.transformation_rule}")
            if self.transformation_formula:
                parts.append(f"Formula: {self.transformation_formula}")

        if self.alternative_citations:
            parts.append("Alternatives considered:")
            for alt in self.alternative_citations:
                reason = self.rejection_reasons.get(str(alt), "lower precedence")
                parts.append(f"  - {alt}: {alt.value} (not chosen: {reason})")

        return "\n".join(parts)

    def is_grounded(self) -> bool:
        """Check if this value is fully grounded in source data."""
        # Must have a primary citation
        if not self.primary_citation:
            return False
        # Inferred values have lower grounding
        if self.transformation == TransformationType.INFERRED:
            return self.confidence >= 0.7  # Threshold for acceptable inference
        return True


class ProvenanceTracker:
    """
    Tracks provenance across the pipeline.

    Used to build provenance records as data flows through
    normalization, merging, and derivation.
    """

    def __init__(self, run_id: UUID | None = None):
        self.run_id = run_id
        self._provenance_store: dict[str, Provenance] = {}

    def cite_csv(
        self,
        file_name: str,
        row_number: int,
        field_name: str,
        value: Any
    ) -> Citation:
        """Create a citation for a CSV source."""
        return Citation(
            source_type=SourceType.CSV,
            source_name=file_name,
            record_id=str(row_number),
            field_name=field_name,
            value=value,
        )

    def cite_database(
        self,
        table_name: str,
        primary_key: str,
        field_name: str,
        value: Any
    ) -> Citation:
        """Create a citation for a database source."""
        return Citation(
            source_type=SourceType.DATABASE,
            source_name=table_name,
            record_id=primary_key,
            field_name=field_name,
            value=value,
        )

    def create_direct_provenance(
        self,
        value: Any,
        citation: Citation
    ) -> Provenance:
        """Create provenance for a directly copied value."""
        return Provenance(
            value=value,
            primary_citation=citation,
            transformation=TransformationType.DIRECT,
            confidence=1.0,
            pipeline_run_id=self.run_id,
        )

    def create_merged_provenance(
        self,
        value: Any,
        chosen_citation: Citation,
        alternative_citations: list[Citation],
        rule: str,
        rejection_reasons: dict[str, str],
        confidence: float
    ) -> Provenance:
        """Create provenance for a merged value."""
        return Provenance(
            value=value,
            primary_citation=chosen_citation,
            transformation=TransformationType.MERGED,
            transformation_rule=rule,
            alternative_citations=alternative_citations,
            rejection_reasons=rejection_reasons,
            confidence=confidence,
            pipeline_run_id=self.run_id,
        )

    def create_computed_provenance(
        self,
        value: Any,
        formula: str,
        input_citations: list[Citation],
        confidence: float = 1.0
    ) -> Provenance:
        """Create provenance for a computed/derived value."""
        # Primary citation is the first input
        primary = input_citations[0] if input_citations else Citation(
            source_type=SourceType.DERIVED,
            source_name="computed",
            record_id="formula",
            field_name=formula,
            value=value,
        )

        return Provenance(
            value=value,
            primary_citation=primary,
            transformation=TransformationType.COMPUTED,
            transformation_formula=formula,
            alternative_citations=input_citations[1:] if len(input_citations) > 1 else [],
            confidence=confidence,
            pipeline_run_id=self.run_id,
        )

    def create_inferred_provenance(
        self,
        value: Any,
        inference_method: str,
        supporting_citations: list[Citation],
        confidence: float
    ) -> Provenance:
        """Create provenance for an inferred value (from statistical baseline)."""
        return Provenance(
            value=value,
            primary_citation=Citation(
                source_type=SourceType.INFERRED,
                source_name="baseline_inference",
                record_id=inference_method,
                field_name="inferred",
                value=value,
            ),
            transformation=TransformationType.INFERRED,
            transformation_rule=inference_method,
            alternative_citations=supporting_citations,
            confidence=confidence,
            pipeline_run_id=self.run_id,
        )

    def store(self, key: str, provenance: Provenance) -> None:
        """Store provenance for later retrieval."""
        self._provenance_store[key] = provenance

    def get(self, key: str) -> Provenance | None:
        """Retrieve stored provenance."""
        return self._provenance_store.get(key)

    def get_all(self) -> dict[str, Provenance]:
        """Get all stored provenance."""
        return self._provenance_store.copy()


class GroundedExplanation(BaseModel):
    """
    A grounded explanation for a decision.

    Unlike LLM-generated explanations, this is entirely derived
    from source data and policy references. No hallucination possible.
    """
    decision_type: str  # e.g., "merge", "derivation", "inference"
    entity_type: str  # e.g., "asset", "vulnerability"
    entity_id: str
    field_name: str

    # The decision made
    chosen_value: Any
    confidence: float

    # All sources considered
    source_values: dict[str, Any]  # source_name -> value
    source_citations: dict[str, str]  # source_name -> citation string

    # Why this decision was made
    rule_applied: str
    policy_reference: str  # e.g., "config/agent_manifest.yaml:merge_rules.assets.owner_email"

    # Template-based explanation (no LLM)
    def generate_explanation(self) -> str:
        """Generate a deterministic, grounded explanation."""
        lines = [
            f"Decision: {self.field_name} = {self.chosen_value}",
            f"Confidence: {self.confidence:.0%}",
            "",
            "Sources considered:",
        ]

        for source, value in self.source_values.items():
            citation = self.source_citations.get(source, source)
            chosen = " (CHOSEN)" if value == self.chosen_value else ""
            lines.append(f"  - {source}: {value} [{citation}]{chosen}")

        lines.extend([
            "",
            f"Rule applied: {self.rule_applied}",
            f"Policy reference: {self.policy_reference}",
            "",
            "This decision is deterministic and reproducible.",
        ])

        return "\n".join(lines)
