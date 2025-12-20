"""
Integration tests for the Security Agent.

These tests run the full pipeline against the seed data and verify
end-to-end behavior including normalization, merging, and summarization.
"""

import tempfile
from pathlib import Path

import pytest

from agent import SecurityAgent
from models.common import PipelineStepStatus


class TestSecurityAgentIntegration:
    """Integration tests running the full pipeline."""

    @pytest.mark.asyncio
    async def test_full_pipeline_execution(self, data_dir):
        """Test running the complete pipeline."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )

            run = await agent.run()

            # Pipeline should complete successfully
            assert run.status == PipelineStepStatus.COMPLETED
            assert run.error_message is None

            # Should have processed all seed data
            assert run.assets_processed == 8  # 8 unique assets
            assert run.vulnerabilities_processed > 0

    @pytest.mark.asyncio
    async def test_assets_merged_correctly(self, data_dir):
        """Test that assets from Qualys and CMDB are merged."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Should have 8 unique assets (same hostnames in both sources)
            assert len(agent.assets) == 8

            # Each asset should have data from both sources
            web_asset = next(a for a in agent.assets if "web-01" in a.fqdn)

            # Business unit should come from CMDB
            assert web_asset.business_unit == "ENG"

            # OS should come from Qualys
            assert "Ubuntu" in web_asset.os

    @pytest.mark.asyncio
    async def test_vulnerabilities_deduplicated(self, data_dir):
        """Test that overlapping vulnerabilities are deduplicated."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Count unique (asset, CVE) combinations
            # Seed data has 10 Qualys + 10 Tenable vulns, but some overlap
            # Overlapping: CVE-2024-12345 on web-01, CVE-2023-99999 on db-01,
            #              CVE-2022-5678 on win-01, CVE-2025-11111 on eng-ci-01,
            #              CVE-2020-1350 on hr-app, CVE-2025-22222 on finance-core,
            #              CVE-2021-34527 on sales-portal, CVE-2024-88888 on shared-cache,
            #              CVE-2024-12345 on db-01, CVE-2023-44444 on finance-core

            # All 10 vulns appear in both sources, so should have ~10 unique
            assert len(agent.vulnerabilities) <= 10

    @pytest.mark.asyncio
    async def test_business_unit_summaries_generated(self, data_dir):
        """Test that summaries are generated per business unit."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Should have summaries for each BU in the seed data
            assert len(agent.summaries) > 0

            # Check expected BUs exist
            bu_names = set(agent.summaries.keys())
            assert "ENG" in bu_names or "FIN" in bu_names  # At least some BUs

    @pytest.mark.asyncio
    async def test_critical_vulnerabilities_counted(self, data_dir):
        """Test that critical vulnerabilities are identified."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Seed data has critical vulns:
            # CVE-2023-99999 (severity 5), CVE-2020-1350 (severity 5),
            # CVE-2025-22222 (severity 5)
            total_critical = sum(
                s.critical_count for s in agent.summaries.values()
            )
            assert total_critical >= 2  # At least some critical vulns

    @pytest.mark.asyncio
    async def test_dq_metrics_computed(self, data_dir):
        """Test that data quality metrics are computed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            metrics = agent.metrics
            assert metrics is not None
            assert metrics.total_assets == 8
            assert metrics.total_vulnerabilities > 0

    @pytest.mark.asyncio
    async def test_pipeline_traces_recorded(self, data_dir):
        """Test that execution traces are recorded."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            run = await agent.run()

            # Should have traces for each pipeline step
            assert len(run.traces) > 0

            # Check key steps are traced
            step_names = [t.step_name for t in run.traces]
            assert any("file_reader" in s.lower() or "load" in s.lower()
                      for s in step_names)

    @pytest.mark.asyncio
    async def test_derived_fields_computed(self, data_dir):
        """Test that derived fields are computed correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            for asset in agent.assets:
                # All assets should have derived fields
                assert asset.criticality_score >= 0
                assert asset.criticality_score <= 100
                assert isinstance(asset.is_active, bool)
                assert asset.age_days >= 0

    @pytest.mark.asyncio
    async def test_get_asset_by_id(self, data_dir):
        """Test retrieving an asset by ID."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Get first asset's ID
            first_asset = agent.assets[0]

            # Retrieve by ID
            retrieved = agent.get_asset(first_asset.asset_id)
            assert retrieved is not None
            assert retrieved.fqdn == first_asset.fqdn

    @pytest.mark.asyncio
    async def test_get_asset_vulnerabilities(self, data_dir):
        """Test retrieving vulnerabilities for an asset."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )
            await agent.run()

            # Find an asset with vulnerabilities
            for asset in agent.assets:
                vulns = agent.get_asset_vulnerabilities(asset.asset_id)
                if vulns:
                    # All vulns should belong to this asset
                    for v in vulns:
                        assert v.asset_id == asset.asset_id
                    break


class TestAgentIdempotency:
    """Tests for idempotent behavior."""

    @pytest.mark.asyncio
    async def test_rerun_produces_same_results(self, data_dir):
        """Test that re-running produces consistent results."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            agent = SecurityAgent(
                data_dir=str(data_dir),
                db_path=str(db_path),
            )

            # First run
            await agent.run()
            first_asset_count = len(agent.assets)
            first_vuln_count = len(agent.vulnerabilities)

            # Second run
            await agent.run(force_rerun=True)
            second_asset_count = len(agent.assets)
            second_vuln_count = len(agent.vulnerabilities)

            # Counts should be the same
            assert first_asset_count == second_asset_count
            assert first_vuln_count == second_vuln_count
