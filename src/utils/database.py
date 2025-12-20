"""
SQLite database setup and utilities.

Design decisions:
- Use SQLAlchemy Core (not ORM) for simplicity and explicit SQL
- Store all timestamps as ISO 8601 strings for portability
- Include audit columns (created_at, updated_at) on all tables
- Support idempotent schema creation with IF NOT EXISTS
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Generator

from sqlalchemy import (
    Column,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    event,
    text,
)
from sqlalchemy.engine import Engine

# Default database path
DEFAULT_DB_PATH = Path(__file__).parent.parent.parent / "data" / "security_agent.db"

# SQLAlchemy metadata
metadata = MetaData()

# =============================================================================
# Table definitions
# =============================================================================

# Normalized assets from all sources
normalized_assets = Table(
    "normalized_assets",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("fqdn", String(255), nullable=False, index=True),
    Column("ip_address", String(45)),  # IPv6 max length
    Column("business_unit", String(50), index=True),
    Column("owner_email", String(255)),
    Column("operating_system", String(100)),
    Column("created_at", String(30)),  # ISO 8601
    Column("last_seen", String(30)),
    Column("is_active", Integer, default=1),  # SQLite doesn't have bool
    Column("age_days", Integer),
    Column("criticality_score", Float, default=0.5),
    Column("sources", Text),  # JSON array
    Column("source_ids", Text),  # JSON object
    Column("_created_at", String(30)),  # Audit
    Column("_updated_at", String(30)),
)

# Normalized vulnerabilities after merge
normalized_vulns = Table(
    "normalized_vulns",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("asset_fqdn", String(255), nullable=False, index=True),
    Column("asset_ip", String(45)),
    Column("cve_id", String(20), nullable=False, index=True),
    Column("severity", Integer, nullable=False),  # 1-5
    Column("cvss_score", Float),
    Column("vpr_score", Float),
    Column("status", String(20), default="open", index=True),
    Column("first_seen", String(30)),
    Column("last_seen", String(30)),
    Column("resolved_at", String(30)),
    Column("confidence", Float, default=1.0),
    Column("sources", Text),  # JSON array
    Column("source_vuln_ids", Text),  # JSON object
    Column("_created_at", String(30)),
    Column("_updated_at", String(30)),
)

# Merge decision audit trail
merge_decisions = Table(
    "merge_decisions",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("merged_vuln_id", String(64), index=True),
    Column("match_key", String(300)),
    Column("source_records", Text),  # JSON
    Column("resolutions", Text),  # JSON
    Column("confidence", Float),
    Column("confidence_breakdown", Text),  # JSON
    Column("timestamp", String(30)),
)

# Data quality issues log
dq_issues = Table(
    "dq_issues",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("source", String(20)),
    Column("record_id", String(100)),
    Column("issue_type", String(50), index=True),
    Column("field_name", String(50)),
    Column("description", Text),
    Column("severity", String(20)),
    Column("timestamp", String(30)),
)

# Daily summaries (materialized for fast API access)
daily_summaries = Table(
    "daily_summaries",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("date", String(10), index=True),  # YYYY-MM-DD
    Column("business_unit", String(50), index=True),
    Column("vulnerabilities", Text),  # JSON array
    Column("total_open_vulns", Integer),
    Column("critical_count", Integer),
    Column("high_count", Integer),
    Column("medium_count", Integer),
    Column("low_count", Integer),
    Column("generated_at", String(30)),
)

# Agent run logs for idempotency
run_logs = Table(
    "run_logs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", String(64), unique=True),
    Column("started_at", String(30)),
    Column("completed_at", String(30)),
    Column("status", String(20)),  # running, completed, failed
    Column("steps_executed", Text),  # JSON array
    Column("metrics", Text),  # JSON object
    Column("error", Text),
)

# CMDB assets (source table - populated from seed SQL)
cmdb_assets = Table(
    "cmdb_assets",
    metadata,
    Column("asset_id", String(64), primary_key=True),
    Column("fqdn", Text),
    Column("business_unit", Text),
    Column("owner_email", Text),
    Column("created_at", Text),
)


# =============================================================================
# Database connection and utilities
# =============================================================================

@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Enable foreign keys and WAL mode for SQLite."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()


def get_engine(db_path: Path | str | None = None) -> Engine:
    """Create SQLAlchemy engine for SQLite database."""
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(f"sqlite:///{path}", echo=False)


def init_database(db_path: Path | str | None = None) -> Engine:
    """
    Initialize database with all tables.

    This is idempotent - safe to call multiple times.
    """
    engine = get_engine(db_path)
    metadata.create_all(engine)
    return engine


def seed_cmdb(db_path: Path | str | None = None) -> None:
    """
    Load CMDB seed data from SQL file.

    This runs the seed SQL which handles its own idempotency
    with DELETE before INSERT.
    """
    seed_file = Path(__file__).parent.parent.parent / "data" / "seed_cmdb.sql"
    if not seed_file.exists():
        return

    engine = get_engine(db_path)
    with engine.connect() as conn:
        sql = seed_file.read_text()
        # SQLite requires executing statements one at a time
        for statement in sql.split(";"):
            # Remove comment lines from the statement
            lines = [l for l in statement.split("\n") if not l.strip().startswith("--")]
            clean_statement = "\n".join(lines).strip()
            if clean_statement:
                conn.execute(text(clean_statement))
        conn.commit()


@contextmanager
def get_connection(db_path: Path | str | None = None) -> Generator:
    """Context manager for database connections."""
    engine = get_engine(db_path)
    with engine.connect() as conn:
        yield conn


def now_iso() -> str:
    """Current UTC timestamp in ISO 8601 format."""
    return datetime.utcnow().isoformat() + "Z"


def to_json(obj: Any) -> str:
    """Serialize object to JSON string for storage."""
    return json.dumps(obj, default=str)


def from_json(s: str | None) -> Any:
    """Deserialize JSON string from storage."""
    if s is None:
        return None
    return json.loads(s)
