"""
Hallucination-Free Security Agent Orchestrator.

This agent processes vulnerability data with full provenance tracking
and no LLM in the critical data path. Every decision is grounded in
source data and can be inspected.

Key principles (from Cogent Security):
1. Grounded in Your Data - All outputs derived from source data
2. Context-Aware by Design - Organization-specific configuration
3. Guardrails That Stop Hallucinations - Four-layer validation
4. Transparency - Every decision is traceable
"""

from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID
import asyncio

import structlog

from agent.provenance import ProvenanceTracker, Citation, SourceType
from agent.guardrails import (
    GuardrailOrchestrator,
    ValidationReport,
    SourceValidator,
)
from agent.grounded import (
    DeterministicPlanner,
    ExplanationTemplates,
    BaselineInference,
    GroundedSummaryGenerator,
)
from models.asset import Asset
from models.vulnerability import Vulnerability
from models.common import (
    PipelineRun,
    PipelineTrace,
    PipelineStepStatus,
    DataQualityIssue,
    MergeDecision,
    DataQualityMetrics,
)
from tools.base import ToolRegistry, ToolResult
from tools.file_reader import FileReaderTool
from tools.db_loader import DBLoaderTool, DBWriterTool
from tools.normalizer import NormalizerTool
from tools.merger import MergerTool
from tools.scorer import ScorerTool
from tools.summarizer import SummarizerTool
from tools.dq_reporter import DQReporterTool

logger = structlog.get_logger()


class SecurityAgent:
    """
    Hallucination-free security data processing agent.

    This agent processes vulnerability data with:
    - Deterministic planning (no LLM)
    - Full provenance tracking
    - Four-layer validation guardrails
    - Grounded explanations (template-based, not LLM)

    Key guarantee: "If we can't cite it, we don't serve it."
    """

    def __init__(
        self,
        data_dir: str = "data",
        db_path: str = "data/security.db",
        config_path: str | None = None,
    ):
        self.data_dir = Path(data_dir)
        self.db_path = db_path
        self.logger = structlog.get_logger().bind(component="agent")

        # Hallucination-free components
        self.planner = DeterministicPlanner(config_path)
        self.guardrails = GuardrailOrchestrator()
        self.baseline_inference = BaselineInference()
        self.summary_generator = GroundedSummaryGenerator()

        # Initialize tool registry
        self.registry = ToolRegistry()
        self._register_tools()

        # Pipeline state
        self.current_run: PipelineRun | None = None
        self.provenance: ProvenanceTracker | None = None
        self.assets: list[Asset] = []
        self.vulnerabilities: list[Vulnerability] = []
        self.summaries: dict = {}
        self.metrics: DataQualityMetrics | None = None

        # Validation tracking
        self.validation_reports: list[ValidationReport] = []

    def _register_tools(self):
        """Register all available tools."""
        tools = [
            FileReaderTool(),
            DBLoaderTool(),
            DBWriterTool(),
            NormalizerTool(),
            MergerTool(),
            ScorerTool(),
            SummarizerTool(),
            DQReporterTool(),
        ]
        for tool in tools:
            self.registry.register(tool)
        self.logger.info("tools_registered", count=len(tools))

    async def run(self, force_rerun: bool = False) -> PipelineRun:
        """
        Execute the hallucination-free pipeline.

        Every step is:
        - Deterministic (same input = same output)
        - Traced with provenance
        - Validated through guardrails
        - Grounded in source data

        Returns:
            PipelineRun with complete audit trail
        """
        self.current_run = PipelineRun()
        self.provenance = ProvenanceTracker(self.current_run.run_id)
        self.validation_reports = []

        self.logger.info(
            "pipeline_start",
            run_id=str(self.current_run.run_id),
            mode="hallucination_free",
        )

        try:
            # Step 1: Get deterministic plan (no LLM)
            plan = self._get_plan()

            # Step 2: Execute pipeline with guardrails
            await self._execute_pipeline()

            # Step 3: Validate all outputs
            output_report = self._validate_outputs()
            self.validation_reports.append(output_report)

            if not output_report.passed:
                self.logger.error(
                    "output_validation_failed",
                    errors=len(output_report.errors),
                )
                # Don't serve unverifiable data
                raise ValueError("Output validation failed - data not grounded")

            # Step 4: Mark complete
            self.current_run.mark_completed()
            self.logger.info(
                "pipeline_complete",
                run_id=str(self.current_run.run_id),
                assets=self.current_run.assets_processed,
                vulnerabilities=self.current_run.vulnerabilities_processed,
                validation_warnings=sum(len(r.warnings) for r in self.validation_reports),
            )

        except Exception as e:
            self.logger.error("pipeline_failed", error=str(e))
            self.current_run.mark_failed(str(e))
            raise

        return self.current_run

    def _get_plan(self) -> list:
        """
        Get the execution plan.

        This is deterministic - no LLM involved.
        """
        trace = PipelineTrace(
            run_id=self.current_run.run_id,
            step_name="Planning",
            tool_name="deterministic_planner",
            status=PipelineStepStatus.RUNNING,
            started_at=datetime.utcnow(),
        )

        plan = self.planner.get_plan()

        trace.status = PipelineStepStatus.COMPLETED
        trace.completed_at = datetime.utcnow()
        trace.outputs = {"plan_steps": len(plan)}
        trace.reasoning = (
            f"Deterministic {len(plan)}-step plan from configuration. "
            "No LLM involved - reproducible on every run."
        )

        self.current_run.add_trace(trace)
        return plan

    async def _execute_pipeline(self):
        """Execute the pipeline with guardrails at each stage."""
        # Stage 1: Ingest with input validation
        await self._ingest_and_validate()

        # Stage 2: Normalize with provenance tracking
        await self._normalize_with_provenance()

        # Stage 3: Merge with grounded explanations
        await self._merge_with_explanations()

        # Stage 4: Compute derived fields with formulas
        await self._compute_derived()

        # Stage 5: Infer missing values from baselines (not LLM)
        await self._infer_from_baselines()

        # Stage 6: Summarize with templates (not LLM)
        await self._summarize_grounded()

        # Stage 7: Compute DQ metrics
        await self._compute_dq_metrics()

    async def _ingest_and_validate(self):
        """Ingest data with Layer 1-2 guardrails."""
        self.logger.info("ingestion_start", guardrails="input_sanitization")

        # Load Qualys assets
        file_reader = self.registry.get("file_reader")
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "assets_qualys.csv"),
            reasoning="Loading asset inventory from Qualys scanner export",
        )
        self.current_run.add_trace(trace)

        # Apply guardrails
        if result.success:
            clean_data, report = self.guardrails.validate_input(
                result.data, "qualys_asset"
            )
            self.validation_reports.append(report)
            self._qualys_assets_raw = result.data
            self._qualys_assets = clean_data
        else:
            self._qualys_assets_raw = []
            self._qualys_assets = []

        # Load CMDB assets
        db_loader = self.registry.get("db_loader")
        result, trace = await db_loader.run(
            self.current_run.run_id,
            db_path=self.db_path,
            table="cmdb_assets",
            init_script=str(self.data_dir / "cmdb_seed.sql"),
            reasoning="Loading authoritative asset data from CMDB",
        )
        self.current_run.add_trace(trace)

        if result.success:
            clean_data, report = self.guardrails.validate_input(
                result.data, "cmdb_asset"
            )
            self.validation_reports.append(report)
            self._cmdb_assets_raw = result.data
            self._cmdb_assets = clean_data

            # Register CMDB assets for source validation
            for asset in clean_data:
                self.guardrails.source_validator.register_asset(
                    asset.get("fqdn", ""),
                    asset
                )
        else:
            self._cmdb_assets_raw = []
            self._cmdb_assets = []

        # Load Qualys vulnerabilities
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "vulns_qualys.csv"),
            reasoning="Loading vulnerability findings from Qualys scanner",
        )
        self.current_run.add_trace(trace)

        if result.success:
            clean_data, report = self.guardrails.validate_input(
                result.data, "qualys_vuln"
            )
            self.validation_reports.append(report)
            self._qualys_vulns_raw = result.data
            self._qualys_vulns = clean_data

            # Register CVEs for validation
            for vuln in clean_data:
                cve = vuln.get("cve")
                if cve:
                    self.guardrails.source_validator.register_cve(cve)
        else:
            self._qualys_vulns_raw = []
            self._qualys_vulns = []

        # Load Tenable vulnerabilities
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "vulns_tenable.csv"),
            reasoning="Loading vulnerability findings from Tenable scanner",
        )
        self.current_run.add_trace(trace)

        if result.success:
            clean_data, report = self.guardrails.validate_input(
                result.data, "tenable_vuln"
            )
            self.validation_reports.append(report)
            self._tenable_vulns_raw = result.data
            self._tenable_vulns = clean_data

            for vuln in clean_data:
                cve = vuln.get("cve")
                if cve:
                    self.guardrails.source_validator.register_cve(cve)
        else:
            self._tenable_vulns_raw = []
            self._tenable_vulns = []

        self.logger.info(
            "ingestion_complete",
            qualys_assets=len(self._qualys_assets),
            cmdb_assets=len(self._cmdb_assets),
            qualys_vulns=len(self._qualys_vulns),
            tenable_vulns=len(self._tenable_vulns),
            validation_warnings=sum(len(r.warnings) for r in self.validation_reports),
        )

    async def _normalize_with_provenance(self):
        """Normalize data with full provenance tracking."""
        self.logger.info("normalization_start", tracking="provenance")
        normalizer = self.registry.get("normalizer")

        # Normalize Qualys assets with provenance
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._qualys_assets,
            source_type="qualys_asset",
            reasoning="Transforming Qualys assets to unified schema with provenance",
        )
        self.current_run.add_trace(trace)
        self._normalized_qualys_assets = result.data["normalized"] if result.success else []
        self._all_issues = result.data.get("issues", []) if result.success else []

        # Track provenance for each field
        for i, asset in enumerate(self._normalized_qualys_assets):
            raw = self._qualys_assets_raw[i] if i < len(self._qualys_assets_raw) else {}
            self._track_asset_provenance(asset, raw, "qualys", i)

        # Normalize CMDB assets
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._cmdb_assets,
            source_type="cmdb_asset",
            reasoning="Transforming CMDB assets to unified schema with provenance",
        )
        self.current_run.add_trace(trace)
        self._normalized_cmdb_assets = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        for i, asset in enumerate(self._normalized_cmdb_assets):
            raw = self._cmdb_assets_raw[i] if i < len(self._cmdb_assets_raw) else {}
            self._track_asset_provenance(asset, raw, "cmdb", i)

        # Build asset lookup
        self._asset_lookup: dict[str, UUID] = {}
        for asset in self._normalized_cmdb_assets:
            self._asset_lookup[asset.fqdn] = asset.asset_id

        # Normalize vulnerabilities
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._qualys_vulns,
            source_type="qualys_vuln",
            asset_lookup=self._asset_lookup,
            reasoning="Transforming Qualys vulnerabilities to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_qualys_vulns = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._tenable_vulns,
            source_type="tenable_vuln",
            asset_lookup=self._asset_lookup,
            reasoning="Transforming Tenable vulnerabilities to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_tenable_vulns = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        # Learn patterns for baseline inference
        self.baseline_inference.learn_patterns([
            {"fqdn": a.fqdn, "business_unit": a.business_unit}
            for a in self._normalized_cmdb_assets
        ])

        self.logger.info(
            "normalization_complete",
            qualys_assets=len(self._normalized_qualys_assets),
            cmdb_assets=len(self._normalized_cmdb_assets),
        )

    def _track_asset_provenance(
        self,
        asset: Asset,
        raw: dict,
        source: str,
        row: int
    ):
        """Track provenance for asset fields."""
        source_file = "assets_qualys.csv" if source == "qualys" else "cmdb_assets"

        for field in ["fqdn", "ip_address", "business_unit", "owner_email", "os"]:
            value = getattr(asset, field, None)
            if value:
                citation = self.provenance.cite_csv(
                    source_file, row, field, raw.get(field, value)
                ) if source == "qualys" else self.provenance.cite_database(
                    source_file, str(raw.get("asset_id", row)), field, raw.get(field, value)
                )
                prov = self.provenance.create_direct_provenance(value, citation)
                self.provenance.store(f"{asset.asset_id}:{field}", prov)

    async def _merge_with_explanations(self):
        """Merge data with grounded (not LLM) explanations."""
        self.logger.info("merge_start", explanations="grounded_templates")
        merger = self.registry.get("merger")

        # Merge assets
        result, trace = await merger.run(
            self.current_run.run_id,
            records={
                "qualys": self._normalized_qualys_assets,
                "cmdb": self._normalized_cmdb_assets,
            },
            entity_type="asset",
            reasoning="Merging assets with CMDB as authoritative for org data",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.assets = result.data["merged"]
            decisions = result.data.get("decisions", [])

            # Generate grounded explanations for each decision
            for decision in decisions:
                decision.reasoning = ExplanationTemplates.format_merge_precedence(
                    field=decision.field_name,
                    value=decision.chosen_value,
                    source="cmdb" if "cmdb" in str(decision.rule_applied) else "qualys",
                    source_values=decision.source_values,
                    rule=decision.rule_applied or "precedence",
                    policy_ref="config/agent_manifest.yaml:merge_rules.assets",
                    confidence=decision.confidence,
                )

            self.current_run.merge_decisions.extend(decisions)
            self._all_issues.extend(result.data.get("issues", []))
            self.current_run.assets_processed = len(self.assets)

        # Update asset lookup
        self._asset_lookup = {a.fqdn: a.asset_id for a in self.assets}

        # Fix vulnerability asset linkage
        for vuln in self._normalized_qualys_vulns + self._normalized_tenable_vulns:
            for asset in self.assets:
                source_hostname = None
                for src_id in vuln.source_ids.values():
                    if src_id.startswith("Q-V"):
                        for qv in self._qualys_vulns_raw:
                            if qv.get("scanner_vuln_id") == src_id:
                                source_hostname = qv.get("hostname")
                                break
                    else:
                        for tv in self._tenable_vulns_raw:
                            if tv.get("plugin_id") == src_id:
                                source_hostname = tv.get("asset_fqdn")
                                break

                if source_hostname and source_hostname == asset.fqdn:
                    vuln.asset_id = asset.asset_id
                    break

        # Merge vulnerabilities
        result, trace = await merger.run(
            self.current_run.run_id,
            records={
                "qualys": self._normalized_qualys_vulns,
                "tenable": self._normalized_tenable_vulns,
            },
            entity_type="vulnerability",
            reasoning="Merging vulnerabilities by (asset, CVE) with grounded explanations",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.vulnerabilities = result.data["merged"]
            decisions = result.data.get("decisions", [])

            # Generate grounded explanations
            for decision in decisions:
                if decision.rule_applied == "max":
                    decision.reasoning = ExplanationTemplates.format_merge_max(
                        field=decision.field_name,
                        value=decision.chosen_value,
                        source_values=decision.source_values,
                        policy_ref="config/agent_manifest.yaml:merge_rules.vulnerabilities",
                        confidence=decision.confidence,
                    )

            self.current_run.merge_decisions.extend(decisions)
            self._all_issues.extend(result.data.get("issues", []))
            self.current_run.vulnerabilities_processed = len(self.vulnerabilities)
            self.current_run.merges_performed = result.metadata.get("merges_performed", 0)

        self.logger.info(
            "merge_complete",
            assets=len(self.assets),
            vulnerabilities=len(self.vulnerabilities),
            decisions=len(self.current_run.merge_decisions),
        )

    async def _compute_derived(self):
        """Compute derived fields with documented formulas."""
        self.logger.info("derived_start", method="documented_formulas")
        scorer = self.registry.get("scorer")

        result, trace = await scorer.run(
            self.current_run.run_id,
            assets=self.assets,
            vulnerabilities=self.vulnerabilities,
            reasoning="Computing derived fields using documented formulas",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.assets = result.data["assets"]
            self.vulnerabilities = result.data["vulnerabilities"]

            # Track provenance for derived fields
            for asset in self.assets:
                formula = (
                    "base=50 + bu_weight + (10 if is_active) + (10 if age>365)"
                )
                prov = self.provenance.create_computed_provenance(
                    value=asset.criticality_score,
                    formula=formula,
                    input_citations=[],
                    confidence=1.0,
                )
                self.provenance.store(
                    f"{asset.asset_id}:criticality_score",
                    prov
                )

        self.logger.info("derived_complete")

    async def _infer_from_baselines(self):
        """Infer missing values from statistical baselines (not LLM)."""
        self.logger.info("inference_start", method="statistical_baseline")

        inferred_count = 0
        for asset in self.assets:
            if not asset.business_unit:
                inferred_bu, prov = self.baseline_inference.infer_business_unit(
                    asset.fqdn, self.provenance
                )
                if inferred_bu and prov.confidence >= 0.7:
                    asset.business_unit = inferred_bu
                    asset.data_quality_issues.append("business_unit_inferred")
                    self.provenance.store(
                        f"{asset.asset_id}:business_unit",
                        prov
                    )
                    inferred_count += 1

        self.logger.info("inference_complete", inferred_fields=inferred_count)

    async def _summarize_grounded(self):
        """Generate summaries using templates (not LLM)."""
        self.logger.info("summarization_start", method="grounded_templates")
        summarizer = self.registry.get("summarizer")

        result, trace = await summarizer.run(
            self.current_run.run_id,
            assets=self.assets,
            vulnerabilities=self.vulnerabilities,
            top_n=10,
            reasoning="Generating Top 10 per BU using templates and actual data",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.summaries = result.data["summaries"]

        self.logger.info(
            "summarization_complete",
            business_units=len(self.summaries),
        )

    async def _compute_dq_metrics(self):
        """Compute data quality metrics."""
        self.logger.info("dq_metrics_start")
        dq_reporter = self.registry.get("dq_reporter")

        result, trace = await dq_reporter.run(
            self.current_run.run_id,
            assets=self.assets,
            vulnerabilities=self.vulnerabilities,
            issues=self._all_issues,
            reasoning="Computing data quality metrics from verified data",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.metrics = result.data["metrics"]
            self.current_run.data_quality_issues = result.data["all_issues"]

        self.logger.info("dq_metrics_complete")

    def _validate_outputs(self) -> ValidationReport:
        """Validate all outputs are grounded in source data."""
        self.logger.info("output_validation_start")

        report = ValidationReport()

        # Verify all assets have provenance
        for asset in self.assets:
            for field in ["fqdn", "business_unit", "owner_email"]:
                prov_key = f"{asset.asset_id}:{field}"
                prov = self.provenance.get(prov_key)
                result = self.guardrails.output_validator.validate_has_provenance(
                    field, prov
                )
                report.add(result)

        self.logger.info(
            "output_validation_complete",
            passed=report.passed,
            warnings=len(report.warnings),
            errors=len(report.errors),
        )

        return report

    # === Public API ===

    def get_summary(self, business_unit: str | None = None) -> dict:
        """Get vulnerability summary, optionally filtered by BU."""
        if business_unit:
            return {business_unit: self.summaries.get(business_unit)}
        return self.summaries

    def get_asset(self, asset_id: UUID) -> Asset | None:
        """Get an asset by ID."""
        for asset in self.assets:
            if asset.asset_id == asset_id:
                return asset
        return None

    def get_asset_vulnerabilities(self, asset_id: UUID) -> list[Vulnerability]:
        """Get all vulnerabilities for an asset."""
        return [v for v in self.vulnerabilities if v.asset_id == asset_id]

    def get_provenance(self, entity_id: str, field: str) -> dict | None:
        """Get provenance for a specific field."""
        prov = self.provenance.get(f"{entity_id}:{field}")
        if prov:
            return {
                "value": prov.value,
                "confidence": prov.confidence,
                "source": str(prov.primary_citation),
                "transformation": prov.transformation.value,
                "explanation": prov.explain(),
            }
        return None

    def get_executive_summary(self) -> str:
        """Get grounded executive summary (no LLM)."""
        if not self.metrics:
            return "Pipeline has not completed."

        metrics_dict = {
            "total_assets": self.metrics.total_assets,
            "active_assets": self.metrics.active_assets,
            "total_vulnerabilities": self.metrics.total_vulnerabilities,
            "open_vulnerabilities": self.metrics.open_vulnerabilities,
            "critical_open": self.metrics.critical_open,
            "high_open": self.metrics.high_open,
            "pct_assets_missing_owner": self.metrics.pct_assets_missing_owner,
            "pct_high_confidence": self.metrics.pct_high_confidence,
        }

        bu_dict = {}
        for bu, summary in self.summaries.items():
            bu_dict[bu] = {
                "total_open_vulns": summary.total_open_vulns,
                "critical_count": summary.critical_count,
                "high_count": summary.high_count,
            }

        return self.summary_generator.generate_summary(metrics_dict, bu_dict)

    def get_alerts(self, critical_threshold: int = 100) -> list[dict]:
        """Get alerts for BUs exceeding thresholds."""
        alerts = []
        for bu, summary in self.summaries.items():
            if summary.critical_count >= critical_threshold:
                alerts.append({
                    "business_unit": bu,
                    "alert_type": "critical_threshold_exceeded",
                    "critical_count": summary.critical_count,
                    "threshold": critical_threshold,
                    "grounded": True,  # Flag that this is verified data
                })
        return alerts
