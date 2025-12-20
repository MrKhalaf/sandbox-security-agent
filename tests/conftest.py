"""
Pytest configuration and shared fixtures.

Fixtures provide consistent test data based on the seed files,
enabling reliable and reproducible tests.
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import pytest

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from models.asset import Asset, QualysAsset, CMDBAsset
from models.vulnerability import (
    Vulnerability,
    QualysVulnerability,
    TenableVulnerability,
    VulnerabilityStatus,
)
from models.common import DataQualityMetrics


@pytest.fixture
def data_dir():
    """Path to seed data directory."""
    return Path(__file__).parent.parent / "data"


@pytest.fixture
def sample_qualys_asset():
    """Sample Qualys asset record."""
    return QualysAsset(
        qid="Q-A-001",
        hostname="web-01.acme.local",
        ip="10.0.1.10",
        last_seen=datetime(2025, 8, 25, 10, 15, 0, tzinfo=timezone.utc),
        os="Ubuntu 22.04",
        owner="alice@acme.com",
    )


@pytest.fixture
def sample_cmdb_asset():
    """Sample CMDB asset record."""
    return CMDBAsset(
        asset_id=UUID("11111111-1111-1111-1111-111111111111"),
        fqdn="web-01.acme.local",
        business_unit="ENG",
        owner_email="alice@acme.com",
        created_at=datetime(2024, 11, 5, 9, 0, 0, tzinfo=timezone.utc),
    )


@pytest.fixture
def sample_qualys_vuln():
    """Sample Qualys vulnerability record."""
    return QualysVulnerability(
        scanner_vuln_id="Q-V-1001",
        hostname="web-01.acme.local",
        ip="10.0.1.10",
        cve="CVE-2024-12345",
        severity=4,
        detected_at=datetime(2025, 8, 24, 8, 0, 0, tzinfo=timezone.utc),
        resolved_at=None,
    )


@pytest.fixture
def sample_tenable_vuln():
    """Sample Tenable vulnerability record - same CVE as Qualys."""
    return TenableVulnerability(
        plugin_id="19506",
        asset_fqdn="web-01.acme.local",
        asset_ip="10.0.1.10",
        cve="CVE-2024-12345",
        cvss=8.7,
        vpr=6.2,
        first_seen=datetime(2025, 8, 24, 9, 10, 0, tzinfo=timezone.utc),
        last_seen=datetime(2025, 8, 29, 9, 30, 0, tzinfo=timezone.utc),
        status="open",
    )


@pytest.fixture
def merged_asset(sample_qualys_asset, sample_cmdb_asset):
    """Asset merged from Qualys and CMDB."""
    asset = Asset(
        asset_id=sample_cmdb_asset.asset_id,
        fqdn="web-01.acme.local",
        ip_address="10.0.1.10",
        business_unit="ENG",
        owner_email="alice@acme.com",
        os="Ubuntu 22.04",
        created_at=sample_cmdb_asset.created_at,
        last_seen=sample_qualys_asset.last_seen,
        sources=["qualys", "cmdb"],
    )
    asset.compute_derived_fields(datetime(2025, 8, 30, 0, 0, 0, tzinfo=timezone.utc))
    return asset


@pytest.fixture
def all_qualys_assets():
    """All 8 Qualys assets from seed data."""
    return [
        {"qid": "Q-A-001", "hostname": "web-01.acme.local", "ip": "10.0.1.10",
         "last_seen": "2025-08-25T10:15:00Z", "os": "Ubuntu 22.04", "owner": "alice@acme.com"},
        {"qid": "Q-A-002", "hostname": "db-01.acme.local", "ip": "10.0.1.20",
         "last_seen": "2025-08-28T02:05:00Z", "os": "Ubuntu 20.04", "owner": "bob@acme.com"},
        {"qid": "Q-A-003", "hostname": "win-01.acme.local", "ip": "10.0.2.10",
         "last_seen": "2025-08-22T18:45:00Z", "os": "Windows Server 2019", "owner": "carol@acme.com"},
        {"qid": "Q-A-004", "hostname": "eng-ci-01.acme.local", "ip": "10.0.3.50",
         "last_seen": "2025-08-29T12:30:00Z", "os": "Ubuntu 22.04", "owner": "devops@acme.com"},
        {"qid": "Q-A-005", "hostname": "hr-app-01.acme.local", "ip": "10.0.4.10",
         "last_seen": "2025-08-18T09:00:00Z", "os": "Ubuntu 18.04", "owner": "hr-owner@acme.com"},
        {"qid": "Q-A-006", "hostname": "finance-core-01.acme.local", "ip": "10.0.5.10",
         "last_seen": "2025-08-29T21:10:00Z", "os": "Windows Server 2022", "owner": "finops@acme.com"},
        {"qid": "Q-A-007", "hostname": "sales-portal-01.acme.local", "ip": "10.0.6.10",
         "last_seen": "2025-08-27T07:25:00Z", "os": "Ubuntu 22.04", "owner": "salesit@acme.com"},
        {"qid": "Q-A-008", "hostname": "shared-cache-01.acme.local", "ip": "10.0.7.10",
         "last_seen": "2025-08-23T11:40:00Z", "os": "Ubuntu 22.04", "owner": "platform@acme.com"},
    ]


@pytest.fixture
def all_cmdb_assets():
    """All 8 CMDB assets from seed data."""
    return [
        {"asset_id": "11111111-1111-1111-1111-111111111111", "fqdn": "web-01.acme.local",
         "business_unit": "ENG", "owner_email": "alice@acme.com", "created_at": "2024-11-05T09:00:00Z"},
        {"asset_id": "22222222-2222-2222-2222-222222222222", "fqdn": "db-01.acme.local",
         "business_unit": "ENG", "owner_email": "bob@acme.com", "created_at": "2023-07-12T12:00:00Z"},
        {"asset_id": "33333333-3333-3333-3333-333333333333", "fqdn": "win-01.acme.local",
         "business_unit": "FIN", "owner_email": "carol@acme.com", "created_at": "2025-01-20T08:30:00Z"},
        {"asset_id": "44444444-4444-4444-4444-444444444444", "fqdn": "eng-ci-01.acme.local",
         "business_unit": "ENG", "owner_email": "devops@acme.com", "created_at": "2024-03-01T10:10:00Z"},
        {"asset_id": "55555555-5555-5555-5555-555555555555", "fqdn": "hr-app-01.acme.local",
         "business_unit": "HR", "owner_email": "hr-sys@acme.com", "created_at": "2022-12-01T14:00:00Z"},
        {"asset_id": "66666666-6666-6666-6666-666666666666", "fqdn": "finance-core-01.acme.local",
         "business_unit": "FIN", "owner_email": "finops@acme.com", "created_at": "2023-02-15T16:45:00Z"},
        {"asset_id": "77777777-7777-7777-7777-777777777777", "fqdn": "sales-portal-01.acme.local",
         "business_unit": "SALES", "owner_email": "salesit@acme.com", "created_at": "2024-05-22T09:15:00Z"},
        {"asset_id": "88888888-8888-8888-8888-888888888888", "fqdn": "shared-cache-01.acme.local",
         "business_unit": "PLATFORM", "owner_email": "platform@acme.com", "created_at": "2023-09-09T11:25:00Z"},
    ]


@pytest.fixture
def all_qualys_vulns():
    """All 10 Qualys vulnerability records from seed data."""
    return [
        {"scanner_vuln_id": "Q-V-1001", "hostname": "web-01.acme.local", "ip": "10.0.1.10",
         "cve": "CVE-2024-12345", "severity": "4", "detected_at": "2025-08-24T08:00:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1002", "hostname": "db-01.acme.local", "ip": "10.0.1.20",
         "cve": "CVE-2023-99999", "severity": "5", "detected_at": "2025-08-27T10:00:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1003", "hostname": "win-01.acme.local", "ip": "10.0.2.10",
         "cve": "CVE-2022-5678", "severity": "3", "detected_at": "2025-08-20T06:00:00Z", "resolved_at": "2025-08-28T13:00:00Z"},
        {"scanner_vuln_id": "Q-V-1004", "hostname": "eng-ci-01.acme.local", "ip": "10.0.3.50",
         "cve": "CVE-2025-11111", "severity": "4", "detected_at": "2025-08-29T10:30:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1005", "hostname": "hr-app-01.acme.local", "ip": "10.0.4.10",
         "cve": "CVE-2020-1350", "severity": "5", "detected_at": "2025-08-10T12:00:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1006", "hostname": "finance-core-01.acme.local", "ip": "10.0.5.10",
         "cve": "CVE-2025-22222", "severity": "5", "detected_at": "2025-08-29T20:50:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1007", "hostname": "sales-portal-01.acme.local", "ip": "10.0.6.10",
         "cve": "CVE-2021-34527", "severity": "4", "detected_at": "2025-08-26T07:20:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1008", "hostname": "shared-cache-01.acme.local", "ip": "10.0.7.10",
         "cve": "CVE-2024-88888", "severity": "2", "detected_at": "2025-08-22T09:45:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1009", "hostname": "db-01.acme.local", "ip": "10.0.1.20",
         "cve": "CVE-2024-12345", "severity": "4", "detected_at": "2025-08-28T11:15:00Z", "resolved_at": ""},
        {"scanner_vuln_id": "Q-V-1010", "hostname": "finance-core-01.acme.local", "ip": "10.0.5.10",
         "cve": "CVE-2023-44444", "severity": "3", "detected_at": "2025-08-25T19:00:00Z", "resolved_at": "2025-08-29T04:00:00Z"},
    ]


@pytest.fixture
def all_tenable_vulns():
    """All 10 Tenable vulnerability records from seed data."""
    return [
        {"plugin_id": "19506", "asset_fqdn": "web-01.acme.local", "asset_ip": "10.0.1.10",
         "cve": "CVE-2024-12345", "cvss": "8.7", "vpr": "6.2",
         "first_seen": "2025-08-24T09:10:00Z", "last_seen": "2025-08-29T09:30:00Z", "status": "open"},
        {"plugin_id": "21111", "asset_fqdn": "db-01.acme.local", "asset_ip": "10.0.1.20",
         "cve": "CVE-2023-99999", "cvss": "9.8", "vpr": "7.9",
         "first_seen": "2025-08-27T10:05:00Z", "last_seen": "2025-08-29T03:15:00Z", "status": "open"},
        {"plugin_id": "30999", "asset_fqdn": "win-01.acme.local", "asset_ip": "10.0.2.10",
         "cve": "CVE-2022-5678", "cvss": "6.5", "vpr": "5.0",
         "first_seen": "2025-08-20T06:05:00Z", "last_seen": "2025-08-28T12:30:00Z", "status": "closed"},
        {"plugin_id": "40001", "asset_fqdn": "eng-ci-01.acme.local", "asset_ip": "10.0.3.50",
         "cve": "CVE-2025-11111", "cvss": "7.3", "vpr": "6.8",
         "first_seen": "2025-08-29T10:35:00Z", "last_seen": "2025-08-29T11:00:00Z", "status": "open"},
        {"plugin_id": "50002", "asset_fqdn": "hr-app-01.acme.local", "asset_ip": "10.0.4.10",
         "cve": "CVE-2020-1350", "cvss": "10.0", "vpr": "8.5",
         "first_seen": "2025-08-10T12:05:00Z", "last_seen": "2025-08-25T08:00:00Z", "status": "open"},
        {"plugin_id": "60003", "asset_fqdn": "finance-core-01.acme.local", "asset_ip": "10.0.5.10",
         "cve": "CVE-2025-22222", "cvss": "9.0", "vpr": "7.5",
         "first_seen": "2025-08-29T20:55:00Z", "last_seen": "2025-08-30T00:10:00Z", "status": "open"},
        {"plugin_id": "70004", "asset_fqdn": "sales-portal-01.acme.local", "asset_ip": "10.0.6.10",
         "cve": "CVE-2021-34527", "cvss": "8.1", "vpr": "6.9",
         "first_seen": "2025-08-26T07:25:00Z", "last_seen": "2025-08-27T15:45:00Z", "status": "open"},
        {"plugin_id": "80005", "asset_fqdn": "shared-cache-01.acme.local", "asset_ip": "10.0.7.10",
         "cve": "CVE-2024-88888", "cvss": "4.3", "vpr": "3.1",
         "first_seen": "2025-08-22T09:50:00Z", "last_seen": "2025-08-23T10:00:00Z", "status": "open"},
        {"plugin_id": "90006", "asset_fqdn": "db-01.acme.local", "asset_ip": "10.0.1.20",
         "cve": "CVE-2024-12345", "cvss": "7.2", "vpr": "5.4",
         "first_seen": "2025-08-28T11:20:00Z", "last_seen": "2025-08-29T14:00:00Z", "status": "open"},
        {"plugin_id": "100007", "asset_fqdn": "finance-core-01.acme.local", "asset_ip": "10.0.5.10",
         "cve": "CVE-2023-44444", "cvss": "6.8", "vpr": "4.9",
         "first_seen": "2025-08-25T19:05:00Z", "last_seen": "2025-08-29T05:00:00Z", "status": "closed"},
    ]
