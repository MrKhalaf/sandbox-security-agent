"""
Pytest configuration and fixtures.

Provides reusable test fixtures for:
- Temporary database
- Sample data
- Tool instances
"""

import os
import tempfile
from pathlib import Path

import pytest

from src.utils.database import init_database, seed_cmdb, get_engine


@pytest.fixture(scope="session")
def project_root():
    """Get project root directory."""
    return Path(__file__).parent.parent


@pytest.fixture(scope="session")
def data_dir(project_root):
    """Get data directory with seed files."""
    return project_root / "data"


@pytest.fixture
def temp_db():
    """Create a temporary database for testing."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = Path(f.name)

    # Initialize schema
    engine = get_engine(db_path)
    init_database(db_path)

    yield db_path

    # Cleanup
    try:
        os.unlink(db_path)
    except Exception:
        pass


@pytest.fixture
def sample_qualys_assets():
    """Sample Qualys asset records."""
    return [
        {
            "qid": "Q-A-001",
            "hostname": "web-01.acme.local",
            "ip": "10.0.1.10",
            "last_seen": "2025-08-25T10:15:00Z",
            "os": "Ubuntu 22.04",
            "owner": "alice@acme.com",
        },
        {
            "qid": "Q-A-002",
            "hostname": "db-01.acme.local",
            "ip": "10.0.1.20",
            "last_seen": "2025-08-28T02:05:00Z",
            "os": "Ubuntu 20.04",
            "owner": "bob@acme.com",
        },
    ]


@pytest.fixture
def sample_cmdb_assets():
    """Sample CMDB asset records."""
    return [
        {
            "asset_id": "11111111-1111-1111-1111-111111111111",
            "fqdn": "web-01.acme.local",
            "business_unit": "ENG",
            "owner_email": "alice@acme.com",
            "created_at": "2024-11-05T09:00:00Z",
        },
        {
            "asset_id": "22222222-2222-2222-2222-222222222222",
            "fqdn": "db-01.acme.local",
            "business_unit": "ENG",
            "owner_email": "bob@acme.com",
            "created_at": "2023-07-12T12:00:00Z",
        },
    ]


@pytest.fixture
def sample_qualys_vulns():
    """Sample Qualys vulnerability records."""
    return [
        {
            "scanner_vuln_id": "Q-V-1001",
            "hostname": "web-01.acme.local",
            "ip": "10.0.1.10",
            "cve": "CVE-2024-12345",
            "severity": "4",
            "detected_at": "2025-08-24T08:00:00Z",
            "resolved_at": None,
        },
        {
            "scanner_vuln_id": "Q-V-1002",
            "hostname": "db-01.acme.local",
            "ip": "10.0.1.20",
            "cve": "CVE-2023-99999",
            "severity": "5",
            "detected_at": "2025-08-27T10:00:00Z",
            "resolved_at": None,
        },
    ]


@pytest.fixture
def sample_tenable_vulns():
    """Sample Tenable vulnerability records."""
    return [
        {
            "plugin_id": "19506",
            "asset_fqdn": "web-01.acme.local",
            "asset_ip": "10.0.1.10",
            "cve": "CVE-2024-12345",
            "cvss": "8.7",
            "vpr": "6.2",
            "first_seen": "2025-08-24T09:10:00Z",
            "last_seen": "2025-08-29T09:30:00Z",
            "status": "open",
        },
        {
            "plugin_id": "21111",
            "asset_fqdn": "db-01.acme.local",
            "asset_ip": "10.0.1.20",
            "cve": "CVE-2023-99999",
            "cvss": "9.8",
            "vpr": "7.9",
            "first_seen": "2025-08-27T10:05:00Z",
            "last_seen": "2025-08-29T03:15:00Z",
            "status": "open",
        },
    ]
