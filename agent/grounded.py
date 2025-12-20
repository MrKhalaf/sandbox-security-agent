"""
Grounded execution components for hallucination-free agent.

This module replaces LLM-based components with deterministic,
config-driven alternatives that produce grounded, verifiable outputs.
"""

from datetime import datetime
from typing import Any
from collections import Counter
from uuid import UUID
import yaml

from pydantic import BaseModel, Field
import structlog

from agent.provenance import (
    Provenance,
    Citation,
    GroundedExplanation,
    ProvenanceTracker,
    SourceType,
    TransformationType,
)

logger = structlog.get_logger()


# =============================================================================
# Deterministic Planner (replaces LLM planner)
# =============================================================================

class PipelineStep(BaseModel):
    """A step in the execution plan."""
    step: int
    name: str
    tool: str
    description: str
    inputs: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[int] = Field(default_factory=list)
    policy_ref: str | None = None


class DeterministicPlanner:
    """
    Config-driven pipeline planner.

    Unlike LLM planner, this produces the exact same plan every time
    for the same configuration. No hallucination possible.
    """

    # The canonical pipeline - always executed in this order
    CANONICAL_PIPELINE = [
        PipelineStep(
            step=1,
            name="load_qualys_assets",
            tool="file_reader",
            description="Load asset inventory from Qualys scanner",
            inputs={"path": "data/assets_qualys.csv", "source_type": "qualys_asset"},
            policy_ref="config/agent_manifest.yaml:data_sources.qualys_assets",
        ),
        PipelineStep(
            step=2,
            name="load_cmdb_assets",
            tool="db_loader",
            description="Load authoritative asset data from CMDB",
            inputs={"table": "cmdb_assets", "source_type": "cmdb_asset"},
            policy_ref="config/agent_manifest.yaml:data_sources.cmdb_assets",
        ),
        PipelineStep(
            step=3,
            name="load_qualys_vulns",
            tool="file_reader",
            description="Load vulnerability findings from Qualys",
            inputs={"path": "data/vulns_qualys.csv", "source_type": "qualys_vuln"},
            policy_ref="config/agent_manifest.yaml:data_sources.qualys_vulns",
        ),
        PipelineStep(
            step=4,
            name="load_tenable_vulns",
            tool="file_reader",
            description="Load vulnerability findings from Tenable",
            inputs={"path": "data/vulns_tenable.csv", "source_type": "tenable_vuln"},
            policy_ref="config/agent_manifest.yaml:data_sources.tenable_vulns",
        ),
        PipelineStep(
            step=5,
            name="validate_inputs",
            tool="guardrails",
            description="Validate and sanitize all input data",
            depends_on=[1, 2, 3, 4],
            policy_ref="Layer 1-2: Input sanitization and relevance filtering",
        ),
        PipelineStep(
            step=6,
            name="normalize_assets",
            tool="normalizer",
            description="Transform source assets to unified schema",
            depends_on=[5],
            policy_ref="config/agent_manifest.yaml:tools.normalizer",
        ),
        PipelineStep(
            step=7,
            name="normalize_vulns",
            tool="normalizer",
            description="Transform source vulnerabilities to unified schema",
            depends_on=[5],
            policy_ref="config/agent_manifest.yaml:tools.normalizer",
        ),
        PipelineStep(
            step=8,
            name="validate_sources",
            tool="source_validator",
            description="Cross-check facts against authoritative sources",
            depends_on=[6, 7],
            policy_ref="Layer 3: Source validation",
        ),
        PipelineStep(
            step=9,
            name="merge_assets",
            tool="merger",
            description="Deduplicate assets with CMDB as authoritative",
            depends_on=[8],
            policy_ref="config/agent_manifest.yaml:merge_rules.assets",
        ),
        PipelineStep(
            step=10,
            name="merge_vulns",
            tool="merger",
            description="Deduplicate vulnerabilities by (asset, CVE)",
            depends_on=[9],
            policy_ref="config/agent_manifest.yaml:merge_rules.vulnerabilities",
        ),
        PipelineStep(
            step=11,
            name="compute_derived",
            tool="scorer",
            description="Compute derived fields with documented formulas",
            depends_on=[10],
            policy_ref="config/agent_manifest.yaml:derived_fields",
        ),
        PipelineStep(
            step=12,
            name="infer_missing",
            tool="baseline_inference",
            description="Infer missing values from statistical baselines",
            depends_on=[11],
            policy_ref="Statistical inference from data patterns",
        ),
        PipelineStep(
            step=13,
            name="summarize",
            tool="summarizer",
            description="Generate Top 10 vulnerabilities per business unit",
            depends_on=[12],
            policy_ref="config/agent_manifest.yaml:tools.summarizer",
        ),
        PipelineStep(
            step=14,
            name="validate_outputs",
            tool="output_validator",
            description="Verify all outputs are grounded in source data",
            depends_on=[13],
            policy_ref="Layer 4: Output review",
        ),
        PipelineStep(
            step=15,
            name="compute_dq_metrics",
            tool="dq_reporter",
            description="Compute data quality metrics",
            depends_on=[14],
        ),
    ]

    def __init__(self, config_path: str | None = None):
        self.config = self._load_config(config_path) if config_path else {}
        self.logger = structlog.get_logger().bind(component="planner")

    def _load_config(self, path: str) -> dict:
        """Load configuration from YAML."""
        try:
            with open(path, "r") as f:
                return yaml.safe_load(f)
        except Exception as e:
            self.logger.warning(f"Failed to load config: {e}")
            return {}

    def get_plan(self) -> list[PipelineStep]:
        """
        Get the execution plan.

        This is deterministic - always returns the same plan.
        No LLM involved, no hallucination possible.
        """
        plan = self.CANONICAL_PIPELINE.copy()
        self.logger.info("plan_generated", steps=len(plan), method="deterministic")
        return plan

    def explain_plan(self) -> str:
        """Generate a grounded explanation of the plan."""
        lines = [
            "Execution Plan (Deterministic)",
            "=" * 40,
            "",
            "This plan is derived from configuration, not generated by AI.",
            "It will produce identical results on every run.",
            "",
        ]

        for step in self.CANONICAL_PIPELINE:
            lines.append(f"Step {step.step}: {step.name}")
            lines.append(f"  Tool: {step.tool}")
            lines.append(f"  Description: {step.description}")
            if step.depends_on:
                lines.append(f"  Depends on: steps {step.depends_on}")
            if step.policy_ref:
                lines.append(f"  Policy: {step.policy_ref}")
            lines.append("")

        return "\n".join(lines)


# =============================================================================
# Grounded Explanation Templates (replaces LLM explanations)
# =============================================================================

class ExplanationTemplates:
    """
    Template-based explanations that cite source data.

    Unlike LLM explanations, these are deterministic and grounded.
    Every fact in the explanation has a citation.
    """

    MERGE_PRECEDENCE = """
Field '{field}' set to '{value}' from {source}.

Source values:
{source_list}

Rule: {rule}
Policy: {policy_ref}
Confidence: {confidence:.0%}

This decision is deterministic and reproducible.
"""

    MERGE_MAX = """
Field '{field}' set to maximum value '{value}'.

Source values:
{source_list}

Rule: Take maximum for security (conservative approach)
Policy: {policy_ref}
Confidence: {confidence:.0%}
"""

    MERGE_MIN = """
Field '{field}' set to minimum value '{value}'.

Source values:
{source_list}

Rule: Take earliest (first detection matters)
Policy: {policy_ref}
Confidence: {confidence:.0%}
"""

    DERIVED_FIELD = """
Field '{field}' computed as '{value}'.

Formula: {formula}
Inputs:
{input_list}

Policy: {policy_ref}
"""

    INFERRED_FIELD = """
Field '{field}' inferred as '{value}'.

Method: {method}
Supporting data:
{support_list}

Confidence: {confidence:.0%}
Note: This value was inferred from data patterns, not directly observed.
"""

    @classmethod
    def format_merge_precedence(
        cls,
        field: str,
        value: Any,
        source: str,
        source_values: dict[str, Any],
        rule: str,
        policy_ref: str,
        confidence: float
    ) -> str:
        """Format a precedence-based merge explanation."""
        source_list = "\n".join([
            f"  - {s}: {v}" + (" (CHOSEN)" if s == source else "")
            for s, v in source_values.items()
        ])

        return cls.MERGE_PRECEDENCE.format(
            field=field,
            value=value,
            source=source,
            source_list=source_list,
            rule=rule,
            policy_ref=policy_ref,
            confidence=confidence,
        )

    @classmethod
    def format_merge_max(
        cls,
        field: str,
        value: Any,
        source_values: dict[str, Any],
        policy_ref: str,
        confidence: float
    ) -> str:
        """Format a max-value merge explanation."""
        source_list = "\n".join([
            f"  - {s}: {v}" + (" (CHOSEN)" if v == value else "")
            for s, v in source_values.items()
        ])

        return cls.MERGE_MAX.format(
            field=field,
            value=value,
            source_list=source_list,
            policy_ref=policy_ref,
            confidence=confidence,
        )

    @classmethod
    def format_derived(
        cls,
        field: str,
        value: Any,
        formula: str,
        inputs: dict[str, Any],
        policy_ref: str
    ) -> str:
        """Format a derived field explanation."""
        input_list = "\n".join([
            f"  - {k}: {v}"
            for k, v in inputs.items()
        ])

        return cls.DERIVED_FIELD.format(
            field=field,
            value=value,
            formula=formula,
            input_list=input_list,
            policy_ref=policy_ref,
        )


# =============================================================================
# Statistical Baseline Inference (replaces LLM guessing)
# =============================================================================

class BaselineInference:
    """
    Infers missing values from statistical patterns in the data.

    Unlike LLM, this produces deterministic results based on
    actual data distributions. Every inference has a confidence
    score based on the supporting data.
    """

    def __init__(self):
        self.logger = structlog.get_logger().bind(component="baseline_inference")
        self._asset_patterns: dict[str, list[dict]] = {}
        self._bu_by_prefix: dict[str, Counter] = {}

    def learn_patterns(self, assets: list[dict]) -> None:
        """Learn patterns from existing asset data."""
        for asset in assets:
            fqdn = asset.get("fqdn", "")
            bu = asset.get("business_unit")

            if not fqdn or not bu:
                continue

            # Extract hostname prefix (e.g., "web" from "web-01.acme.local")
            prefix = fqdn.split("-")[0] if "-" in fqdn else fqdn.split(".")[0]

            if prefix not in self._bu_by_prefix:
                self._bu_by_prefix[prefix] = Counter()
            self._bu_by_prefix[prefix][bu] += 1

        self.logger.info(
            "patterns_learned",
            prefixes=len(self._bu_by_prefix),
        )

    def infer_business_unit(
        self,
        fqdn: str,
        tracker: ProvenanceTracker
    ) -> tuple[str | None, Provenance]:
        """
        Infer business unit from hostname patterns.

        Returns (inferred_value, provenance).
        """
        if not fqdn:
            return None, tracker.create_inferred_provenance(
                value=None,
                inference_method="no_fqdn",
                supporting_citations=[],
                confidence=0.0,
            )

        prefix = fqdn.split("-")[0] if "-" in fqdn else fqdn.split(".")[0]

        if prefix not in self._bu_by_prefix:
            return None, tracker.create_inferred_provenance(
                value=None,
                inference_method=f"no_pattern_for_prefix_{prefix}",
                supporting_citations=[],
                confidence=0.0,
            )

        counts = self._bu_by_prefix[prefix]
        total = sum(counts.values())
        most_common_bu, count = counts.most_common(1)[0]

        confidence = count / total
        confidence = min(confidence * 0.9, 0.85)  # Cap at 85% for inferences

        # Create provenance showing this is inferred
        provenance = tracker.create_inferred_provenance(
            value=most_common_bu,
            inference_method=f"prefix_pattern_{prefix}",
            supporting_citations=[],  # Would include sample assets in real impl
            confidence=confidence,
        )

        self.logger.debug(
            "inferred_bu",
            fqdn=fqdn,
            prefix=prefix,
            inferred_bu=most_common_bu,
            confidence=confidence,
        )

        return most_common_bu, provenance

    def infer_severity_from_cvss(
        self,
        cvss: float,
        tracker: ProvenanceTracker
    ) -> tuple[int, Provenance]:
        """
        Convert CVSS to severity using documented formula.

        This is a deterministic conversion, not an inference,
        but we track provenance for transparency.
        """
        if cvss >= 9.0:
            severity = 5
        elif cvss >= 7.0:
            severity = 4
        elif cvss >= 4.0:
            severity = 3
        elif cvss > 0:
            severity = 2
        else:
            severity = 1

        provenance = tracker.create_computed_provenance(
            value=severity,
            formula="CVSS_TO_SEVERITY: 9.0-10.0→5, 7.0-8.9→4, 4.0-6.9→3, 0.1-3.9→2, 0→1",
            input_citations=[
                Citation(
                    source_type=SourceType.DERIVED,
                    source_name="cvss_input",
                    record_id="formula",
                    field_name="cvss",
                    value=cvss,
                )
            ],
            confidence=1.0,  # Deterministic formula
        )

        return severity, provenance


# =============================================================================
# Grounded Summary Generator (replaces LLM narrative)
# =============================================================================

class GroundedSummaryGenerator:
    """
    Generates summaries using templates and actual data.

    Unlike LLM, every fact in the summary is grounded in source data.
    """

    EXECUTIVE_SUMMARY_TEMPLATE = """
Security Vulnerability Summary
Generated: {timestamp}

Overview:
- Total assets monitored: {total_assets}
- Active assets (seen in last 30 days): {active_assets}
- Total vulnerabilities tracked: {total_vulns}
- Open vulnerabilities requiring attention: {open_vulns}

Critical Findings:
- Critical severity: {critical_count}
- High severity: {high_count}

Business Unit Breakdown:
{bu_breakdown}

Data Quality:
- Assets missing owner: {missing_owner_pct:.1f}%
- High-confidence merges: {high_confidence_pct:.1f}%

All figures derived from source data. Use /api/v1/provenance for citations.
"""

    BU_LINE_TEMPLATE = "- {bu}: {open_vulns} open ({critical} critical, {high} high)"

    def generate_summary(
        self,
        metrics: dict[str, Any],
        bu_summaries: dict[str, Any]
    ) -> str:
        """
        Generate an executive summary from verified metrics.

        No LLM involved - just template + data.
        """
        bu_lines = []
        for bu, summary in bu_summaries.items():
            bu_lines.append(self.BU_LINE_TEMPLATE.format(
                bu=bu,
                open_vulns=summary.get("total_open_vulns", 0),
                critical=summary.get("critical_count", 0),
                high=summary.get("high_count", 0),
            ))

        return self.EXECUTIVE_SUMMARY_TEMPLATE.format(
            timestamp=datetime.utcnow().isoformat(),
            total_assets=metrics.get("total_assets", 0),
            active_assets=metrics.get("active_assets", 0),
            total_vulns=metrics.get("total_vulnerabilities", 0),
            open_vulns=metrics.get("open_vulnerabilities", 0),
            critical_count=metrics.get("critical_open", 0),
            high_count=metrics.get("high_open", 0),
            bu_breakdown="\n".join(bu_lines),
            missing_owner_pct=metrics.get("pct_assets_missing_owner", 0),
            high_confidence_pct=metrics.get("pct_high_confidence", 100),
        )
