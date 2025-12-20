"""
Hallucination-Free Security Agent.

This agent processes vulnerability and asset data with complete
provenance tracking and deterministic, auditable decision-making.

Key Design Principles:
- No LLM in critical data path (deterministic planner)
- Every value traceable to source (provenance system)
- Four-layer validation guardrails
- Template-based explanations (grounded, not generated)
- Statistical inference for missing data (not LLM guessing)

Pipeline Stages:
1. Ingest with input sanitization
2. Normalize with explicit mappings
3. Validate sources against authoritative systems
4. Merge with deterministic rules
5. Derive fields with documented formulas
6. Validate outputs for provenance
7. Serve with transparency

"If we can't cite it, we don't serve it."
"""

from agent.orchestrator import SecurityAgent
from agent.provenance import (
    Provenance,
    ProvenanceTracker,
    Citation,
    GroundedExplanation,
    SourceType,
    TransformationType,
)
from agent.guardrails import (
    GuardrailOrchestrator,
    InputSanitizer,
    RelevanceFilter,
    SourceValidator,
    OutputValidator,
    ValidationResult,
    ValidationReport,
)
from agent.grounded import (
    DeterministicPlanner,
    PipelineStep,
    ExplanationTemplates,
    BaselineInference,
    GroundedSummaryGenerator,
)
from agent.llm import LLMClient, LLMConfig  # Optional, post-hoc only

__all__ = [
    # Core agent
    "SecurityAgent",
    # Provenance system
    "Provenance",
    "ProvenanceTracker",
    "Citation",
    "GroundedExplanation",
    "SourceType",
    "TransformationType",
    # Guardrails
    "GuardrailOrchestrator",
    "InputSanitizer",
    "RelevanceFilter",
    "SourceValidator",
    "OutputValidator",
    "ValidationResult",
    "ValidationReport",
    # Grounded execution
    "DeterministicPlanner",
    "PipelineStep",
    "ExplanationTemplates",
    "BaselineInference",
    "GroundedSummaryGenerator",
    # Optional LLM (post-hoc only)
    "LLMClient",
    "LLMConfig",
]
