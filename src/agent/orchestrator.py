"""
Agent Orchestrator - The planning and execution loop.

This is the "brain" of the agent. It:
1. Reads the manifest to understand its capabilities
2. Plans the sequence of tool invocations
3. Executes tools in order, passing data between them
4. Logs decisions and handles errors
5. Persists results to database

The orchestrator is DETERMINISTIC - same inputs produce same outputs.
This is critical for production reliability.
"""

import hashlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.tools import create_default_registry
from src.tools.base import ToolResult
from src.utils.database import (
    init_database,
    seed_cmdb,
    get_connection,
    run_logs,
    dq_issues as dq_issues_table,
    merge_decisions as merge_decisions_table,
    daily_summaries,
    normalized_assets,
    normalized_vulns,
    to_json,
    now_iso,
)


logger = logging.getLogger(__name__)


@dataclass
class PipelineStep:
    """A single step in the agent pipeline."""
    name: str
    tool: str
    inputs: dict = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)


@dataclass
class PipelineResult:
    """Result of running the full pipeline."""
    run_id: str
    success: bool
    steps_executed: list[str]
    step_results: dict[str, ToolResult]
    metrics: dict
    error: str | None = None
    started_at: str = ""
    completed_at: str = ""
    duration_ms: float = 0


class AgentOrchestrator:
    """
    Orchestrates the end-to-end vulnerability consolidation pipeline.

    The pipeline:
    1. Ingest assets from Qualys CSV and CMDB
    2. Normalize assets to unified schema
    3. Merge duplicate assets
    4. Ingest vulns from Qualys and Tenable
    5. Normalize vulns to unified schema
    6. Deduplicate vulns by (asset_fqdn, cve_id)
    7. Merge duplicate vulns with confidence scoring
    8. Generate Top 10 summaries per BU
    9. Persist everything to database
    """

    def __init__(
        self,
        manifest_path: Path | str | None = None,
        data_dir: Path | str | None = None,
    ):
        self.manifest_path = Path(manifest_path) if manifest_path else Path("manifest.yaml")
        self.data_dir = Path(data_dir) if data_dir else Path("data")
        self.registry = create_default_registry()
        self.manifest = self._load_manifest()

    def _load_manifest(self) -> dict:
        """Load agent manifest configuration."""
        if self.manifest_path.exists():
            with open(self.manifest_path) as f:
                return yaml.safe_load(f)
        return {}

    def run(self) -> PipelineResult:
        """
        Execute the full pipeline.

        This is the main entry point for running the agent.
        """
        run_id = str(uuid.uuid4())[:8]
        started_at = now_iso()
        start_time = time.time()

        logger.info(f"Starting pipeline run: {run_id}")

        steps_executed = []
        step_results = {}
        all_dq_issues = []
        all_merge_decisions = []

        try:
            # Initialize database
            init_database()
            seed_cmdb()
            steps_executed.append("init_database")
            logger.info("Database initialized")

            # =========================================================
            # STEP 1: Ingest assets
            # =========================================================
            logger.info("Step 1: Ingesting assets...")

            # 1a. Read Qualys assets CSV
            file_reader = self.registry.get("file_reader")
            qualys_assets_result = file_reader.execute(
                file_path=self.data_dir / "assets_qualys.csv"
            )
            step_results["read_qualys_assets"] = qualys_assets_result
            steps_executed.append("read_qualys_assets")

            if not qualys_assets_result.success:
                raise RuntimeError(f"Failed to read Qualys assets: {qualys_assets_result.error}")

            # 1b. Read CMDB assets from database
            db_loader = self.registry.get("db_loader")
            cmdb_assets_result = db_loader.execute(table_name="cmdb_assets")
            step_results["read_cmdb_assets"] = cmdb_assets_result
            steps_executed.append("read_cmdb_assets")

            if not cmdb_assets_result.success:
                raise RuntimeError(f"Failed to read CMDB assets: {cmdb_assets_result.error}")

            logger.info(f"  Qualys assets: {qualys_assets_result.row_count}")
            logger.info(f"  CMDB assets: {cmdb_assets_result.row_count}")

            # =========================================================
            # STEP 2: Normalize assets
            # =========================================================
            logger.info("Step 2: Normalizing assets...")

            normalizer = self.registry.get("normalizer")

            # Normalize Qualys assets
            norm_qualys_assets = normalizer.execute(
                records=qualys_assets_result.data,
                source_type="qualys_asset"
            )
            step_results["normalize_qualys_assets"] = norm_qualys_assets
            steps_executed.append("normalize_qualys_assets")
            all_dq_issues.extend(norm_qualys_assets.dq_issues)

            # Normalize CMDB assets
            norm_cmdb_assets = normalizer.execute(
                records=cmdb_assets_result.data,
                source_type="cmdb_asset"
            )
            step_results["normalize_cmdb_assets"] = norm_cmdb_assets
            steps_executed.append("normalize_cmdb_assets")
            all_dq_issues.extend(norm_cmdb_assets.dq_issues)

            # Combine all normalized assets
            all_norm_assets = norm_qualys_assets.data + norm_cmdb_assets.data
            logger.info(f"  Normalized assets: {len(all_norm_assets)}")

            # =========================================================
            # STEP 3: Deduplicate and merge assets
            # =========================================================
            logger.info("Step 3: Deduplicating assets...")

            deduplicator = self.registry.get("deduplicator")
            dedup_assets = deduplicator.execute(
                records=all_norm_assets,
                match_keys=["fqdn"]
            )
            step_results["dedup_assets"] = dedup_assets
            steps_executed.append("dedup_assets")

            unique_assets = dedup_assets.data["unique_records"]
            dup_asset_groups = dedup_assets.data["duplicate_groups"]
            logger.info(f"  Unique assets: {len(unique_assets)}")
            logger.info(f"  Duplicate groups: {len(dup_asset_groups)}")

            # Merge duplicate assets
            merger = self.registry.get("merger")
            if dup_asset_groups:
                merged_assets_result = merger.execute(
                    duplicate_groups=dup_asset_groups,
                    entity_type="asset"
                )
                step_results["merge_assets"] = merged_assets_result
                steps_executed.append("merge_assets")
                all_dq_issues.extend(merged_assets_result.dq_issues)

                merged_assets = merged_assets_result.data["merged_records"]
                all_merge_decisions.extend(merged_assets_result.data["merge_decisions"])
            else:
                merged_assets = []

            # Final assets = unique + merged
            final_assets = unique_assets + merged_assets
            logger.info(f"  Final assets: {len(final_assets)}")

            # =========================================================
            # STEP 4: Ingest vulnerabilities
            # =========================================================
            logger.info("Step 4: Ingesting vulnerabilities...")

            # 4a. Read Qualys vulns
            qualys_vulns_result = file_reader.execute(
                file_path=self.data_dir / "vulns_qualys.csv"
            )
            step_results["read_qualys_vulns"] = qualys_vulns_result
            steps_executed.append("read_qualys_vulns")

            # 4b. Read Tenable vulns
            tenable_vulns_result = file_reader.execute(
                file_path=self.data_dir / "vulns_tenable.csv"
            )
            step_results["read_tenable_vulns"] = tenable_vulns_result
            steps_executed.append("read_tenable_vulns")

            logger.info(f"  Qualys vulns: {qualys_vulns_result.row_count}")
            logger.info(f"  Tenable vulns: {tenable_vulns_result.row_count}")

            # =========================================================
            # STEP 5: Normalize vulnerabilities
            # =========================================================
            logger.info("Step 5: Normalizing vulnerabilities...")

            # Normalize Qualys vulns
            norm_qualys_vulns = normalizer.execute(
                records=qualys_vulns_result.data,
                source_type="qualys_vuln"
            )
            step_results["normalize_qualys_vulns"] = norm_qualys_vulns
            steps_executed.append("normalize_qualys_vulns")
            all_dq_issues.extend(norm_qualys_vulns.dq_issues)

            # Normalize Tenable vulns
            norm_tenable_vulns = normalizer.execute(
                records=tenable_vulns_result.data,
                source_type="tenable_vuln"
            )
            step_results["normalize_tenable_vulns"] = norm_tenable_vulns
            steps_executed.append("normalize_tenable_vulns")
            all_dq_issues.extend(norm_tenable_vulns.dq_issues)

            all_norm_vulns = norm_qualys_vulns.data + norm_tenable_vulns.data
            logger.info(f"  Normalized vulns: {len(all_norm_vulns)}")

            # =========================================================
            # STEP 6: Deduplicate and merge vulnerabilities
            # =========================================================
            logger.info("Step 6: Deduplicating vulnerabilities...")

            dedup_vulns = deduplicator.execute(
                records=all_norm_vulns,
                match_keys=["asset_fqdn", "cve_id"]
            )
            step_results["dedup_vulns"] = dedup_vulns
            steps_executed.append("dedup_vulns")

            unique_vulns = dedup_vulns.data["unique_records"]
            dup_vuln_groups = dedup_vulns.data["duplicate_groups"]
            logger.info(f"  Unique vulns: {len(unique_vulns)}")
            logger.info(f"  Duplicate groups: {len(dup_vuln_groups)}")

            # Merge duplicate vulns
            if dup_vuln_groups:
                merged_vulns_result = merger.execute(
                    duplicate_groups=dup_vuln_groups,
                    entity_type="vulnerability"
                )
                step_results["merge_vulns"] = merged_vulns_result
                steps_executed.append("merge_vulns")
                all_dq_issues.extend(merged_vulns_result.dq_issues)

                merged_vulns = merged_vulns_result.data["merged_records"]
                all_merge_decisions.extend(merged_vulns_result.data["merge_decisions"])
            else:
                merged_vulns = []

            final_vulns = unique_vulns + merged_vulns
            logger.info(f"  Final vulns: {len(final_vulns)}")

            # =========================================================
            # STEP 7: Generate summaries
            # =========================================================
            logger.info("Step 7: Generating summaries...")

            summarizer = self.registry.get("summarizer")
            summary_result = summarizer.execute(
                vulnerabilities=final_vulns,
                assets=final_assets,
                top_n=10
            )
            step_results["summarize"] = summary_result
            steps_executed.append("summarize")
            all_dq_issues.extend(summary_result.dq_issues)

            summaries = summary_result.data["summaries"]
            totals = summary_result.data["totals"]
            logger.info(f"  Summaries generated for {len(summaries)} BUs")
            logger.info(f"  Total open vulns: {totals['total_open_vulns']}")

            # =========================================================
            # STEP 8: Persist to database
            # =========================================================
            logger.info("Step 8: Persisting to database...")

            db_writer = self.registry.get("db_writer")

            # Write assets
            assets_write = db_writer.execute(
                table_name="normalized_assets",
                records=final_assets,
                mode="replace"
            )
            step_results["write_assets"] = assets_write
            steps_executed.append("write_assets")

            # Write vulns
            vulns_write = db_writer.execute(
                table_name="normalized_vulns",
                records=final_vulns,
                mode="replace"
            )
            step_results["write_vulns"] = vulns_write
            steps_executed.append("write_vulns")

            # Write summaries
            summary_records = list(summaries.values())
            summaries_write = db_writer.execute(
                table_name="daily_summaries",
                records=summary_records,
                mode="replace"
            )
            step_results["write_summaries"] = summaries_write
            steps_executed.append("write_summaries")

            # Write merge decisions
            if all_merge_decisions:
                decisions_write = db_writer.execute(
                    table_name="merge_decisions",
                    records=all_merge_decisions,
                    mode="replace"
                )
                step_results["write_merge_decisions"] = decisions_write
                steps_executed.append("write_merge_decisions")

            # Write DQ issues
            if all_dq_issues:
                # Add IDs to DQ issues
                for i, issue in enumerate(all_dq_issues):
                    if "id" not in issue:
                        issue["id"] = hashlib.sha256(f"dq:{i}:{issue}".encode()).hexdigest()[:16]
                    if "timestamp" not in issue:
                        issue["timestamp"] = now_iso()

                dq_write = db_writer.execute(
                    table_name="dq_issues",
                    records=all_dq_issues,
                    mode="replace"
                )
                step_results["write_dq_issues"] = dq_write
                steps_executed.append("write_dq_issues")

            logger.info("  Database writes complete")

            # =========================================================
            # Complete
            # =========================================================
            completed_at = now_iso()
            duration_ms = (time.time() - start_time) * 1000

            metrics = {
                "total_assets": len(final_assets),
                "total_vulns": len(final_vulns),
                "open_vulns": totals["total_open_vulns"],
                "critical_vulns": totals["total_critical"],
                "merge_decisions": len(all_merge_decisions),
                "dq_issues": len(all_dq_issues),
                "duration_ms": duration_ms,
            }

            # Log run to database
            self._log_run(run_id, "completed", started_at, completed_at, steps_executed, metrics)

            logger.info(f"Pipeline completed in {duration_ms:.0f}ms")
            logger.info(f"  Assets: {metrics['total_assets']}, Vulns: {metrics['total_vulns']}")
            logger.info(f"  Open vulns: {metrics['open_vulns']}, Critical: {metrics['critical_vulns']}")

            return PipelineResult(
                run_id=run_id,
                success=True,
                steps_executed=steps_executed,
                step_results=step_results,
                metrics=metrics,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )

        except Exception as e:
            logger.exception(f"Pipeline failed: {e}")
            completed_at = now_iso()
            duration_ms = (time.time() - start_time) * 1000

            self._log_run(run_id, "failed", started_at, completed_at, steps_executed, {}, str(e))

            return PipelineResult(
                run_id=run_id,
                success=False,
                steps_executed=steps_executed,
                step_results=step_results,
                metrics={},
                error=str(e),
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )

    def _log_run(
        self,
        run_id: str,
        status: str,
        started_at: str,
        completed_at: str,
        steps: list[str],
        metrics: dict,
        error: str | None = None
    ):
        """Log pipeline run to database."""
        try:
            with get_connection() as conn:
                conn.execute(
                    run_logs.insert().values(
                        run_id=run_id,
                        status=status,
                        started_at=started_at,
                        completed_at=completed_at,
                        steps_executed=to_json(steps),
                        metrics=to_json(metrics),
                        error=error,
                    )
                )
                conn.commit()
        except Exception as e:
            logger.warning(f"Failed to log run: {e}")


def run_agent(manifest_path: str | None = None, data_dir: str | None = None) -> PipelineResult:
    """
    Convenience function to run the agent.

    This is the main entry point for CLI usage.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    orchestrator = AgentOrchestrator(
        manifest_path=manifest_path,
        data_dir=data_dir,
    )
    return orchestrator.run()
