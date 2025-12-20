"""
Tests for agent tools.

These tests verify tool functionality including file reading,
database operations, normalization, and reporting.
"""

import os
import tempfile
from pathlib import Path
from uuid import UUID

import pytest

from tools.file_reader import FileReaderTool
from tools.db_loader import DBLoaderTool
from tools.normalizer import NormalizerTool
from tools.scorer import ScorerTool
from tools.dq_reporter import DQReporterTool
from models.asset import Asset
from models.vulnerability import Vulnerability, VulnerabilityStatus


class TestFileReaderTool:
    """Tests for FileReaderTool."""

    @pytest.mark.asyncio
    async def test_read_qualys_assets_csv(self, data_dir):
        """Test reading the Qualys assets CSV file."""
        tool = FileReaderTool()
        result = await tool.execute(path=str(data_dir / "assets_qualys.csv"))

        assert result.success
        assert result.metadata["row_count"] == 8
        assert "hostname" in result.metadata["columns"]
        assert "ip" in result.metadata["columns"]

        # Verify first row
        first_row = result.data[0]
        assert first_row["qid"] == "Q-A-001"
        assert first_row["hostname"] == "web-01.acme.local"

    @pytest.mark.asyncio
    async def test_read_vulns_qualys_csv(self, data_dir):
        """Test reading the Qualys vulnerabilities CSV file."""
        tool = FileReaderTool()
        result = await tool.execute(path=str(data_dir / "vulns_qualys.csv"))

        assert result.success
        assert result.metadata["row_count"] == 10
        assert "cve" in result.metadata["columns"]
        assert "severity" in result.metadata["columns"]

    @pytest.mark.asyncio
    async def test_read_vulns_tenable_csv(self, data_dir):
        """Test reading the Tenable vulnerabilities CSV file."""
        tool = FileReaderTool()
        result = await tool.execute(path=str(data_dir / "vulns_tenable.csv"))

        assert result.success
        assert result.metadata["row_count"] == 10
        assert "cvss" in result.metadata["columns"]
        assert "vpr" in result.metadata["columns"]

    @pytest.mark.asyncio
    async def test_file_not_found(self):
        """Test error handling for missing files."""
        tool = FileReaderTool()
        result = await tool.execute(path="/nonexistent/file.csv")

        assert not result.success
        assert "not found" in result.error.lower()

    @pytest.mark.asyncio
    async def test_empty_values_converted_to_none(self):
        """Test that empty CSV values become None."""
        # Create a temp CSV with empty values
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write("col1,col2,col3\n")
            f.write("a,,c\n")
            f.write("d,e,\n")
            temp_path = f.name

        try:
            tool = FileReaderTool()
            result = await tool.execute(path=temp_path)

            assert result.success
            assert result.data[0]["col2"] is None
            assert result.data[1]["col3"] is None
        finally:
            os.unlink(temp_path)


class TestDBLoaderTool:
    """Tests for DBLoaderTool."""

    @pytest.mark.asyncio
    async def test_load_cmdb_assets(self, data_dir):
        """Test loading CMDB assets from database."""
        tool = DBLoaderTool()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            result = await tool.execute(
                db_path=str(db_path),
                table="cmdb_assets",
                init_script=str(data_dir / "cmdb_seed.sql"),
            )

            assert result.success
            assert result.metadata["row_count"] == 8

            # Verify first row
            first_row = result.data[0]
            assert first_row["fqdn"] == "web-01.acme.local"
            assert first_row["business_unit"] == "ENG"

    @pytest.mark.asyncio
    async def test_custom_query(self, data_dir):
        """Test custom SQL query."""
        tool = DBLoaderTool()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"

            # First initialize
            await tool.execute(
                db_path=str(db_path),
                table="cmdb_assets",
                init_script=str(data_dir / "cmdb_seed.sql"),
            )

            # Then query with filter
            result = await tool.execute(
                db_path=str(db_path),
                query="SELECT * FROM cmdb_assets WHERE business_unit = 'ENG'",
            )

            assert result.success
            assert result.metadata["row_count"] == 3  # 3 ENG assets


class TestNormalizerTool:
    """Tests for NormalizerTool."""

    @pytest.mark.asyncio
    async def test_normalize_qualys_assets(self, all_qualys_assets):
        """Test normalizing Qualys asset records."""
        tool = NormalizerTool()
        result = await tool.execute(
            data=all_qualys_assets,
            source_type="qualys_asset",
        )

        assert result.success
        normalized = result.data["normalized"]
        assert len(normalized) == 8

        # Check first asset
        first = normalized[0]
        assert isinstance(first, Asset)
        assert first.fqdn == "web-01.acme.local"
        assert first.ip_address == "10.0.1.10"
        assert "qualys" in first.sources

    @pytest.mark.asyncio
    async def test_normalize_cmdb_assets(self, all_cmdb_assets):
        """Test normalizing CMDB asset records."""
        tool = NormalizerTool()
        result = await tool.execute(
            data=all_cmdb_assets,
            source_type="cmdb_asset",
        )

        assert result.success
        normalized = result.data["normalized"]
        assert len(normalized) == 8

        # Check business unit preserved
        first = normalized[0]
        assert first.business_unit == "ENG"

    @pytest.mark.asyncio
    async def test_normalize_qualys_vulns(self, all_qualys_vulns):
        """Test normalizing Qualys vulnerability records."""
        asset_lookup = {
            "web-01.acme.local": UUID("11111111-1111-1111-1111-111111111111"),
            "db-01.acme.local": UUID("22222222-2222-2222-2222-222222222222"),
        }

        tool = NormalizerTool()
        result = await tool.execute(
            data=all_qualys_vulns,
            source_type="qualys_vuln",
            asset_lookup=asset_lookup,
        )

        assert result.success
        normalized = result.data["normalized"]
        assert len(normalized) == 10

        # Check CVE and severity preserved
        first = normalized[0]
        assert isinstance(first, Vulnerability)
        assert first.cve == "CVE-2024-12345"
        assert first.severity == 4

    @pytest.mark.asyncio
    async def test_normalize_tenable_vulns(self, all_tenable_vulns):
        """Test normalizing Tenable vulnerability records."""
        asset_lookup = {
            "web-01.acme.local": UUID("11111111-1111-1111-1111-111111111111"),
        }

        tool = NormalizerTool()
        result = await tool.execute(
            data=all_tenable_vulns,
            source_type="tenable_vuln",
            asset_lookup=asset_lookup,
        )

        assert result.success
        normalized = result.data["normalized"]
        assert len(normalized) == 10

        # Check CVSS preserved
        first = normalized[0]
        assert first.cvss == 8.7
        assert first.vpr == 6.2

    @pytest.mark.asyncio
    async def test_data_quality_issues_detected(self, all_qualys_vulns):
        """Test that DQ issues are detected for missing asset lookups."""
        tool = NormalizerTool()

        # Empty asset lookup - all vulns will have missing asset
        result = await tool.execute(
            data=all_qualys_vulns,
            source_type="qualys_vuln",
            asset_lookup={},
        )

        assert result.success
        issues = result.data["issues"]
        # Should have issues for all vulns missing asset mapping
        assert len(issues) > 0


class TestScorerTool:
    """Tests for ScorerTool."""

    @pytest.mark.asyncio
    async def test_score_assets(self, merged_asset):
        """Test scoring assets with derived fields."""
        tool = ScorerTool()
        result = await tool.execute(assets=[merged_asset])

        assert result.success
        scored = result.data["assets"]
        assert len(scored) == 1

        asset = scored[0]
        assert asset.is_active in [True, False]
        assert asset.age_days >= 0
        assert 0 <= asset.criticality_score <= 100


class TestDQReporterTool:
    """Tests for DQReporterTool."""

    @pytest.mark.asyncio
    async def test_compute_metrics(self, merged_asset):
        """Test computing data quality metrics."""
        # Create test data
        assets = [merged_asset]
        vulns = [
            Vulnerability(
                asset_id=merged_asset.asset_id,
                cve="CVE-2024-12345",
                severity=4,
                first_seen=merged_asset.last_seen,
                last_seen=merged_asset.last_seen,
                status=VulnerabilityStatus.OPEN,
            )
        ]

        tool = DQReporterTool()
        result = await tool.execute(
            assets=assets,
            vulnerabilities=vulns,
        )

        assert result.success
        metrics = result.data["metrics"]

        assert metrics.total_assets == 1
        assert metrics.total_vulnerabilities == 1
        assert metrics.open_vulnerabilities == 1
