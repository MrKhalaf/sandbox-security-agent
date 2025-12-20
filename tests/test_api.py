"""
Tests for the FastAPI application.

These tests verify API endpoint behavior using the test client.
"""

import tempfile
from pathlib import Path
from unittest.mock import patch, AsyncMock

import pytest
from fastapi.testclient import TestClient

# We'll import and test the API after mocking the agent
from api.main import create_app, agent as global_agent


class TestAPIEndpoints:
    """Tests for API endpoints with mocked agent."""

    @pytest.fixture
    def mock_agent(self, merged_asset):
        """Create a mock agent with test data."""
        from models.vulnerability import Vulnerability, VulnerabilityStatus, BusinessUnitSummary, VulnerabilitySummary
        from models.common import DataQualityMetrics, PipelineRun, PipelineStepStatus
        from datetime import datetime, timezone

        mock = AsyncMock()

        # Set up test data
        mock.assets = [merged_asset]
        mock.vulnerabilities = [
            Vulnerability(
                asset_id=merged_asset.asset_id,
                cve="CVE-2024-12345",
                severity=4,
                severity_label="high",
                cvss=8.7,
                first_seen=datetime(2025, 8, 24, 0, 0, 0, tzinfo=timezone.utc),
                last_seen=datetime(2025, 8, 29, 0, 0, 0, tzinfo=timezone.utc),
                status=VulnerabilityStatus.OPEN,
                sources=["qualys", "tenable"],
            )
        ]

        mock.summaries = {
            "ENG": BusinessUnitSummary(
                business_unit="ENG",
                total_assets=1,
                total_open_vulns=1,
                critical_count=0,
                high_count=1,
                medium_count=0,
                low_count=0,
                top_vulnerabilities=[
                    VulnerabilitySummary(
                        vuln_id=mock.vulnerabilities[0].vuln_id,
                        cve="CVE-2024-12345",
                        severity=4,
                        severity_label="high",
                        cvss=8.7,
                        asset_fqdn=merged_asset.fqdn,
                        asset_id=merged_asset.asset_id,
                        business_unit="ENG",
                        first_seen=datetime(2025, 8, 24, 0, 0, 0, tzinfo=timezone.utc),
                        days_open=5,
                    )
                ]
            )
        }

        mock.metrics = DataQualityMetrics(
            total_assets=1,
            active_assets=1,
            assets_missing_owner=0,
            assets_missing_business_unit=0,
            total_vulnerabilities=1,
            open_vulnerabilities=1,
            critical_open=0,
            high_open=1,
        )

        mock.current_run = PipelineRun(
            status=PipelineStepStatus.COMPLETED,
            assets_processed=1,
            vulnerabilities_processed=1,
        )

        mock.get_asset = lambda uid: merged_asset if uid == merged_asset.asset_id else None
        mock.get_asset_vulnerabilities = lambda uid: mock.vulnerabilities if uid == merged_asset.asset_id else []

        return mock

    def test_health_endpoint(self, mock_agent):
        """Test the health check endpoint."""
        # Create app without lifespan to avoid running agent
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/health")

            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "healthy"
            assert data["agent_ready"] is True
            assert data["assets_loaded"] == 1

    def test_summary_endpoint(self, mock_agent):
        """Test the summary endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/summary")

            assert response.status_code == 200
            data = response.json()
            assert "summaries" in data
            assert "ENG" in data["summaries"]
            assert data["summaries"]["ENG"]["total_open_vulns"] == 1

    def test_bu_summary_endpoint(self, mock_agent):
        """Test the business unit summary endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/summary/ENG")

            assert response.status_code == 200
            data = response.json()
            assert data["business_unit"] == "ENG"
            assert data["high_count"] == 1

    def test_bu_summary_not_found(self, mock_agent):
        """Test 404 for unknown business unit."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/summary/UNKNOWN")

            assert response.status_code == 404

    def test_assets_endpoint(self, mock_agent):
        """Test the assets list endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/assets")

            assert response.status_code == 200
            data = response.json()
            assert len(data) == 1
            assert data[0]["fqdn"] == "web-01.acme.local"

    def test_assets_filter_by_bu(self, mock_agent):
        """Test filtering assets by business unit."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/assets?business_unit=ENG")

            assert response.status_code == 200
            data = response.json()
            assert len(data) == 1

    def test_asset_detail_endpoint(self, mock_agent, merged_asset):
        """Test the asset detail endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get(f"/api/v1/assets/{merged_asset.asset_id}")

            assert response.status_code == 200
            data = response.json()
            assert data["fqdn"] == "web-01.acme.local"
            assert "vulnerabilities" in data

    def test_asset_not_found(self, mock_agent):
        """Test 404 for unknown asset."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/assets/99999999-9999-9999-9999-999999999999")

            assert response.status_code == 404

    def test_vulnerabilities_endpoint(self, mock_agent):
        """Test the vulnerabilities list endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/vulnerabilities")

            assert response.status_code == 200
            data = response.json()
            assert len(data) == 1
            assert data[0]["cve"] == "CVE-2024-12345"

    def test_vulnerabilities_filter_by_status(self, mock_agent):
        """Test filtering vulnerabilities by status."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/vulnerabilities?status=open")

            assert response.status_code == 200
            data = response.json()
            assert len(data) == 1

    def test_alerts_endpoint(self, mock_agent):
        """Test the alerts endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            # Use low threshold to trigger alert
            response = client.get("/api/v1/alerts?high_threshold=1")

            assert response.status_code == 200
            data = response.json()
            # Should have alert for ENG (has 1 high vuln)
            assert len(data) >= 1

    def test_dq_metrics_endpoint(self, mock_agent):
        """Test the data quality metrics endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            response = client.get("/api/v1/dq-metrics")

            assert response.status_code == 200
            data = response.json()
            assert data["total_assets"] == 1
            assert data["open_vulnerabilities"] == 1

    def test_pipeline_trace_endpoint(self, mock_agent):
        """Test the pipeline trace endpoint."""
        from fastapi import FastAPI
        from api.main import register_routes

        app = FastAPI()
        register_routes(app)

        with patch("api.main.agent", mock_agent):
            client = TestClient(app)
            run_id = str(mock_agent.current_run.run_id)
            response = client.get(f"/api/v1/traces/{run_id}")

            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "completed"
