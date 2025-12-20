"""
End-to-end integration tests.

Tests the full pipeline from ingestion to API response.
"""

import os
import tempfile
from pathlib import Path

import pytest

from src.agent.orchestrator import AgentOrchestrator
from src.utils.database import get_engine, init_database
from sqlalchemy import text


class TestEndToEndPipeline:
    """Test the complete pipeline with real data."""

    @pytest.fixture
    def temp_data_dir(self, project_root):
        """Use the actual data directory."""
        return project_root / "data"

    @pytest.fixture
    def temp_db_path(self):
        """Create a temporary database."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = Path(f.name)
        yield db_path
        try:
            os.unlink(db_path)
        except Exception:
            pass

    def test_full_pipeline_runs_successfully(self, project_root, temp_data_dir):
        """Test that the pipeline runs end-to-end with seed data."""
        # Use a temp database to avoid polluting the main one
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            # Temporarily override database path
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            result = orchestrator.run()

            assert result.success, f"Pipeline failed: {result.error}"
            assert len(result.steps_executed) > 0

            # Check metrics
            assert result.metrics["total_assets"] > 0
            assert result.metrics["total_vulns"] > 0

            # Verify database has data
            engine = get_engine(temp_db)
            with engine.connect() as conn:
                # Check assets
                assets_count = conn.execute(
                    text("SELECT COUNT(*) FROM normalized_assets")
                ).scalar()
                assert assets_count == 8  # 8 unique assets

                # Check vulns
                vulns_count = conn.execute(
                    text("SELECT COUNT(*) FROM normalized_vulns")
                ).scalar()
                assert vulns_count > 0

                # Check summaries generated
                summaries_count = conn.execute(
                    text("SELECT COUNT(DISTINCT business_unit) FROM daily_summaries")
                ).scalar()
                assert summaries_count > 0

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass

    def test_pipeline_produces_correct_asset_count(self, project_root, temp_data_dir):
        """Test that deduplication works correctly."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            result = orchestrator.run()
            assert result.success

            # Seed data has 8 unique FQDNs
            # Qualys: 8 assets, CMDB: 8 assets
            # All should match by FQDN -> 8 merged assets
            assert result.metrics["total_assets"] == 8

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass

    def test_pipeline_produces_correct_vuln_count(self, project_root, temp_data_dir):
        """Test vulnerability deduplication."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            result = orchestrator.run()
            assert result.success

            # Qualys has 10 vulns, Tenable has 10 vulns
            # Several overlapping (same asset_fqdn + CVE)
            # Unique combinations: 8 (after dedup)
            engine = get_engine(temp_db)
            with engine.connect() as conn:
                vulns = conn.execute(
                    text("SELECT asset_fqdn, cve_id FROM normalized_vulns")
                ).fetchall()

                # Count unique (fqdn, cve) pairs
                unique_pairs = set((v[0], v[1]) for v in vulns)
                assert len(unique_pairs) == len(vulns)  # All should be unique

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass

    def test_pipeline_is_idempotent(self, project_root, temp_data_dir):
        """Test that running twice produces same results."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            # Run twice
            result1 = orchestrator.run()
            result2 = orchestrator.run()

            assert result1.success
            assert result2.success

            # Should have same counts
            assert result1.metrics["total_assets"] == result2.metrics["total_assets"]
            assert result1.metrics["total_vulns"] == result2.metrics["total_vulns"]

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass

    def test_pipeline_records_merge_decisions(self, project_root, temp_data_dir):
        """Test that merge decisions are recorded for explainability."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            result = orchestrator.run()
            assert result.success

            engine = get_engine(temp_db)
            with engine.connect() as conn:
                decisions = conn.execute(
                    text("SELECT COUNT(*) FROM merge_decisions")
                ).scalar()

                # Should have some merge decisions (assets and vulns were merged)
                assert decisions > 0

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass

    def test_business_units_in_summaries(self, project_root, temp_data_dir):
        """Test that all business units have summaries."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            temp_db = Path(f.name)

        try:
            import src.utils.database as db_module
            original_path = db_module.DEFAULT_DB_PATH
            db_module.DEFAULT_DB_PATH = temp_db

            orchestrator = AgentOrchestrator(
                manifest_path=project_root / "manifest.yaml",
                data_dir=temp_data_dir,
            )

            result = orchestrator.run()
            assert result.success

            engine = get_engine(temp_db)
            with engine.connect() as conn:
                bus = conn.execute(
                    text("SELECT DISTINCT business_unit FROM daily_summaries")
                ).fetchall()
                bu_list = [b[0] for b in bus]

                # Expected BUs from CMDB seed data
                expected_bus = ["ENG", "FIN", "HR", "SALES", "PLATFORM"]
                for expected in expected_bus:
                    assert expected in bu_list, f"Missing BU: {expected}"

        finally:
            db_module.DEFAULT_DB_PATH = original_path
            try:
                os.unlink(temp_db)
            except Exception:
                pass
