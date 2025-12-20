"""
Tests for the FastAPI HTTP API.

Uses TestClient for synchronous testing of async endpoints.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from src.api.main import app
from src.utils.database import get_engine, init_database, daily_summaries, normalized_assets, normalized_vulns, to_json


@pytest.fixture(autouse=True)
def setup_database():
    """Initialize database before each test."""
    init_database()


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def seeded_db(temp_db):
    """Seed the database with test data."""
    engine = get_engine(temp_db)

    # Insert test assets
    with engine.connect() as conn:
        conn.execute(normalized_assets.insert().values(
            id="asset-1",
            fqdn="web-01.acme.local",
            ip_address="10.0.1.10",
            business_unit="ENG",
            owner_email="alice@acme.com",
            is_active=1,
            criticality_score=0.8,
            sources=to_json(["qualys_asset", "cmdb_asset"]),
        ))
        conn.execute(normalized_assets.insert().values(
            id="asset-2",
            fqdn="finance-core-01.acme.local",
            ip_address="10.0.5.10",
            business_unit="FIN",
            owner_email="finops@acme.com",
            is_active=1,
            criticality_score=1.0,
            sources=to_json(["cmdb_asset"]),
        ))

        # Insert test vulns
        conn.execute(normalized_vulns.insert().values(
            id="vuln-1",
            asset_fqdn="web-01.acme.local",
            cve_id="CVE-2024-12345",
            severity=4,
            cvss_score=8.7,
            status="open",
            first_seen="2025-08-24T08:00:00Z",
            confidence=0.9,
            sources=to_json(["qualys_vuln", "tenable_vuln"]),
        ))
        conn.execute(normalized_vulns.insert().values(
            id="vuln-2",
            asset_fqdn="finance-core-01.acme.local",
            cve_id="CVE-2025-22222",
            severity=5,
            cvss_score=9.0,
            status="open",
            first_seen="2025-08-29T20:50:00Z",
            confidence=0.95,
            sources=to_json(["qualys_vuln", "tenable_vuln"]),
        ))

        # Insert test summaries
        conn.execute(daily_summaries.insert().values(
            date="2025-08-30",
            business_unit="ENG",
            vulnerabilities=to_json([{"id": "vuln-1", "cve_id": "CVE-2024-12345", "severity": 4}]),
            total_open_vulns=5,
            critical_count=1,
            high_count=2,
            medium_count=1,
            low_count=1,
        ))
        conn.execute(daily_summaries.insert().values(
            date="2025-08-30",
            business_unit="FIN",
            vulnerabilities=to_json([{"id": "vuln-2", "cve_id": "CVE-2025-22222", "severity": 5}]),
            total_open_vulns=3,
            critical_count=2,
            high_count=1,
            medium_count=0,
            low_count=0,
        ))

        conn.commit()

    return temp_db


class TestHealthEndpoint:
    """Test health check endpoint."""

    def test_health_returns_200(self, client):
        """Test health endpoint returns healthy status."""
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data


class TestRootEndpoint:
    """Test root endpoint."""

    def test_root_returns_api_info(self, client):
        """Test root returns API information."""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "name" in data
        assert "docs" in data


class TestSummaryEndpoints:
    """Test vulnerability summary endpoints."""

    def test_get_all_summaries_no_data(self, client):
        """Test all summaries returns 404 when no data."""
        response = client.get("/api/v1/summary")
        assert response.status_code == 404

    def test_get_bu_summary_not_found(self, client):
        """Test BU summary returns 404 for unknown BU."""
        response = client.get("/api/v1/summary/UNKNOWN")
        assert response.status_code == 404


class TestAssetEndpoint:
    """Test asset detail endpoint."""

    def test_get_asset_not_found(self, client):
        """Test asset endpoint returns 404 for unknown asset."""
        response = client.get("/api/v1/assets/unknown-id")
        assert response.status_code == 404


class TestDQMetricsEndpoint:
    """Test data quality metrics endpoint."""

    def test_dq_metrics_returns_metrics(self, client):
        """Test DQ metrics returns expected structure."""
        response = client.get("/api/v1/dq-metrics")
        assert response.status_code == 200
        data = response.json()
        assert "total_assets" in data
        assert "total_vulnerabilities" in data
        assert "missing_owner_percent" in data
        assert "generated_at" in data


class TestAlertsEndpoint:
    """Test alerts endpoint."""

    def test_alerts_with_default_thresholds(self, client):
        """Test alerts returns list with default thresholds."""
        response = client.get("/api/v1/alerts")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    def test_alerts_with_custom_thresholds(self, client):
        """Test alerts accepts custom threshold parameters."""
        response = client.get("/api/v1/alerts?critical_threshold=1&high_threshold=5")
        assert response.status_code == 200
