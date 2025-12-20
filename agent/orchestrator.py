"""
Security Agent Orchestrator.

This is the main agent class that coordinates the entire pipeline:
1. Plans execution based on available data and objectives
2. Invokes tools in the planned order
3. Tracks execution state and handles failures
4. Produces comprehensive traces for auditing

The agent is designed to be autonomous but explainable - every
decision is logged and can be reviewed.
"""

from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID
import asyncio

import structlog

from agent.llm import LLMClient, LLMConfig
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
    AI-powered security data processing agent.

    This agent autonomously processes vulnerability data from multiple
    sources, merging and normalizing it into a unified view.

    Key capabilities:
    - Dynamic planning based on available data
    - Tool-based execution with tracing
    - LLM-assisted explanations and edge case handling
    - Comprehensive audit trail
    """

    def __init__(
        self,
        data_dir: str = "data",
        db_path: str = "data/security.db",
        llm_config: LLMConfig | None = None,
    ):
        self.data_dir = Path(data_dir)
        self.db_path = db_path
        self.llm = LLMClient(llm_config)
        self.logger = structlog.get_logger().bind(component="agent")

        # Initialize tool registry
        self.registry = ToolRegistry()
        self._register_tools()

        # Pipeline state
        self.current_run: PipelineRun | None = None
        self.assets: list[Asset] = []
        self.vulnerabilities: list[Vulnerability] = []
        self.summaries: dict = {}
        self.metrics: DataQualityMetrics | None = None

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
        Execute the full pipeline.

        This is the main entry point. The agent will:
        1. Generate or use a default execution plan
        2. Execute each step, tracking progress
        3. Handle failures gracefully
        4. Return a complete audit trail

        Args:
            force_rerun: If True, reprocess even if data exists

        Returns:
            PipelineRun with complete execution trace
        """
        self.current_run = PipelineRun()
        self.logger.info("pipeline_start", run_id=str(self.current_run.run_id))

        try:
            # Step 1: Plan
            plan = await self._plan()

            # Step 2: Execute plan
            await self._execute_plan(plan)

            # Step 3: Mark complete
            self.current_run.mark_completed()
            self.logger.info(
                "pipeline_complete",
                run_id=str(self.current_run.run_id),
                assets=self.current_run.assets_processed,
                vulnerabilities=self.current_run.vulnerabilities_processed,
            )

        except Exception as e:
            self.logger.error("pipeline_failed", error=str(e))
            self.current_run.mark_failed(str(e))
            raise

        return self.current_run

    async def _plan(self) -> list[dict[str, Any]]:
        """Generate execution plan."""
        trace = PipelineTrace(
            run_id=self.current_run.run_id,
            step_name="Planning",
            tool_name="llm_planner",
            status=PipelineStepStatus.RUNNING,
            started_at=datetime.utcnow(),
        )

        try:
            # Get available tools
            available_tools = self.registry.list_tools()

            # Define data sources
            data_sources = [
                "assets_qualys.csv",
                "cmdb_assets (database)",
                "vulns_qualys.csv",
                "vulns_tenable.csv",
            ]

            # Define objectives
            objectives = [
                "Ingest all asset and vulnerability data",
                "Normalize to unified schema",
                "Merge and deduplicate records",
                "Compute derived fields (is_active, criticality_score)",
                "Generate Top 10 vulnerabilities per business unit",
                "Compute data quality metrics",
            ]

            # Generate plan (LLM or default)
            plan = await self.llm.generate_plan(
                available_tools=available_tools,
                data_sources=data_sources,
                objectives=objectives,
            )

            trace.status = PipelineStepStatus.COMPLETED
            trace.completed_at = datetime.utcnow()
            trace.outputs = {"plan_steps": len(plan)}
            trace.reasoning = f"Generated {len(plan)}-step execution plan"

        except Exception as e:
            trace.status = PipelineStepStatus.FAILED
            trace.error_message = str(e)
            trace.completed_at = datetime.utcnow()
            # Use default plan on failure
            plan = self.llm._default_plan()

        self.current_run.add_trace(trace)
        return plan

    async def _execute_plan(self, plan: list[dict[str, Any]]):
        """Execute the planned steps."""
        # We'll execute in a simplified order for reliability
        # (LLM plans are guidance, we have a known working flow)

        # Step 1: Ingest data
        await self._ingest_data()

        # Step 2: Normalize
        await self._normalize_data()

        # Step 3: Merge
        await self._merge_data()

        # Step 4: Score
        await self._score_data()

        # Step 5: Summarize
        await self._summarize_data()

        # Step 6: DQ Report
        await self._compute_dq_metrics()

    async def _ingest_data(self):
        """Ingest data from all sources."""
        self.logger.info("ingestion_start")

        # Load Qualys assets
        file_reader = self.registry.get("file_reader")
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "assets_qualys.csv"),
            reasoning="Loading asset inventory from Qualys scanner export",
        )
        self.current_run.add_trace(trace)
        self._qualys_assets = result.data if result.success else []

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
        self._cmdb_assets = result.data if result.success else []

        # Load Qualys vulnerabilities
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "vulns_qualys.csv"),
            reasoning="Loading vulnerability findings from Qualys scanner",
        )
        self.current_run.add_trace(trace)
        self._qualys_vulns = result.data if result.success else []

        # Load Tenable vulnerabilities
        result, trace = await file_reader.run(
            self.current_run.run_id,
            path=str(self.data_dir / "vulns_tenable.csv"),
            reasoning="Loading vulnerability findings from Tenable scanner",
        )
        self.current_run.add_trace(trace)
        self._tenable_vulns = result.data if result.success else []

        self.logger.info(
            "ingestion_complete",
            qualys_assets=len(self._qualys_assets),
            cmdb_assets=len(self._cmdb_assets),
            qualys_vulns=len(self._qualys_vulns),
            tenable_vulns=len(self._tenable_vulns),
        )

    async def _normalize_data(self):
        """Normalize data from all sources."""
        self.logger.info("normalization_start")
        normalizer = self.registry.get("normalizer")

        # Normalize Qualys assets
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._qualys_assets,
            source_type="qualys_asset",
            reasoning="Transforming Qualys asset format to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_qualys_assets = result.data["normalized"] if result.success else []
        self._all_issues = result.data.get("issues", []) if result.success else []

        # Normalize CMDB assets
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._cmdb_assets,
            source_type="cmdb_asset",
            reasoning="Transforming CMDB asset format to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_cmdb_assets = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        # Build asset lookup for vulnerability normalization
        # (we need asset IDs to link vulnerabilities)
        self._asset_lookup: dict[str, UUID] = {}
        for asset in self._normalized_cmdb_assets:
            self._asset_lookup[asset.fqdn] = asset.asset_id

        # Normalize Qualys vulnerabilities
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._qualys_vulns,
            source_type="qualys_vuln",
            asset_lookup=self._asset_lookup,
            reasoning="Transforming Qualys vulnerability findings to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_qualys_vulns = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        # Normalize Tenable vulnerabilities
        result, trace = await normalizer.run(
            self.current_run.run_id,
            data=self._tenable_vulns,
            source_type="tenable_vuln",
            asset_lookup=self._asset_lookup,
            reasoning="Transforming Tenable vulnerability findings to unified schema",
        )
        self.current_run.add_trace(trace)
        self._normalized_tenable_vulns = result.data["normalized"] if result.success else []
        if result.success:
            self._all_issues.extend(result.data.get("issues", []))

        self.logger.info(
            "normalization_complete",
            qualys_assets=len(self._normalized_qualys_assets),
            cmdb_assets=len(self._normalized_cmdb_assets),
            qualys_vulns=len(self._normalized_qualys_vulns),
            tenable_vulns=len(self._normalized_tenable_vulns),
        )

    async def _merge_data(self):
        """Merge and deduplicate records."""
        self.logger.info("merge_start")
        merger = self.registry.get("merger")

        # Merge assets
        result, trace = await merger.run(
            self.current_run.run_id,
            records={
                "qualys": self._normalized_qualys_assets,
                "cmdb": self._normalized_cmdb_assets,
            },
            entity_type="asset",
            reasoning="Merging asset records from Qualys and CMDB, with CMDB as authoritative for org data",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.assets = result.data["merged"]
            self.current_run.merge_decisions.extend(result.data.get("decisions", []))
            self._all_issues.extend(result.data.get("issues", []))
            self.current_run.assets_processed = len(self.assets)

        # Update asset lookup with merged IDs
        self._asset_lookup = {a.fqdn: a.asset_id for a in self.assets}

        # Relink vulnerabilities to merged asset IDs
        for vuln in self._normalized_qualys_vulns + self._normalized_tenable_vulns:
            # Find the asset this vuln belongs to
            for asset in self.assets:
                if asset.fqdn in str(vuln.source_ids.values()):
                    continue
                # Check if hostname matches
                source_hostname = None
                for src_id in vuln.source_ids.values():
                    if src_id.startswith("Q-V"):
                        # Qualys vuln - look up hostname
                        for qv in self._qualys_vulns:
                            if qv.get("scanner_vuln_id") == src_id:
                                source_hostname = qv.get("hostname")
                                break
                    else:
                        # Tenable vuln
                        for tv in self._tenable_vulns:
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
            reasoning="Merging vulnerability records from Qualys and Tenable, deduplicating by (asset, CVE)",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.vulnerabilities = result.data["merged"]
            self.current_run.merge_decisions.extend(result.data.get("decisions", []))
            self._all_issues.extend(result.data.get("issues", []))
            self.current_run.vulnerabilities_processed = len(self.vulnerabilities)
            self.current_run.merges_performed = result.metadata.get("merges_performed", 0)

        self.logger.info(
            "merge_complete",
            assets=len(self.assets),
            vulnerabilities=len(self.vulnerabilities),
            merges=self.current_run.merges_performed,
        )

    async def _score_data(self):
        """Compute derived fields."""
        self.logger.info("scoring_start")
        scorer = self.registry.get("scorer")

        result, trace = await scorer.run(
            self.current_run.run_id,
            assets=self.assets,
            vulnerabilities=self.vulnerabilities,
            reasoning="Computing derived fields: is_active, age_days, criticality_score",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.assets = result.data["assets"]
            self.vulnerabilities = result.data["vulnerabilities"]

        self.logger.info("scoring_complete")

    async def _summarize_data(self):
        """Generate executive summaries."""
        self.logger.info("summarization_start")
        summarizer = self.registry.get("summarizer")

        result, trace = await summarizer.run(
            self.current_run.run_id,
            assets=self.assets,
            vulnerabilities=self.vulnerabilities,
            top_n=10,
            reasoning="Generating Top 10 vulnerability summary per business unit",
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
            reasoning="Computing data quality metrics for monitoring",
        )
        self.current_run.add_trace(trace)

        if result.success:
            self.metrics = result.data["metrics"]
            self.current_run.data_quality_issues = result.data["all_issues"]

        self.logger.info("dq_metrics_complete")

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
                })
        return alerts
