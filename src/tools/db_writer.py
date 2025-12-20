"""
DBWriter tool for persisting data to SQLite.

Writes normalized data to database tables with upsert semantics.
"""

import time
from pathlib import Path
from typing import Any

from sqlalchemy import text

from src.tools.base import BaseTool, ToolResult
from src.utils.database import (
    get_engine,
    DEFAULT_DB_PATH,
    normalized_assets,
    normalized_vulns,
    merge_decisions,
    dq_issues,
    daily_summaries,
    to_json,
    now_iso,
)


class DBWriterTool(BaseTool):
    """
    Persists normalized data to SQLite database.

    Key behaviors:
    - Supports append or replace modes
    - Handles JSON serialization of complex fields
    - Adds audit timestamps automatically
    """

    @property
    def name(self) -> str:
        return "db_writer"

    @property
    def description(self) -> str:
        return "Persists normalized data to SQLite"

    def execute(
        self,
        table_name: str,
        records: list[dict],
        mode: str = "replace",
        db_path: str | Path | None = None,
        **kwargs
    ) -> ToolResult:
        """
        Write records to database table.

        Args:
            table_name: Target table name
            records: List of records to write
            mode: 'append' or 'replace' (default: replace)
            db_path: Path to SQLite database (optional)

        Returns:
            ToolResult with count of rows written
        """
        start_time = time.time()
        traces = []

        try:
            if not records:
                traces.append(self._trace("no_records", {"table": table_name}))
                return ToolResult(
                    success=True,
                    data={"rows_written": 0},
                    row_count=0,
                    decision_trace=traces,
                    execution_time_ms=(time.time() - start_time) * 1000,
                )

            engine = get_engine(db_path or DEFAULT_DB_PATH)

            # Get the table object
            table = self._get_table(table_name)
            if table is None:
                return ToolResult(
                    success=False,
                    error=f"Unknown table: {table_name}",
                    execution_time_ms=(time.time() - start_time) * 1000,
                )

            traces.append(self._trace("write_start", {
                "table": table_name,
                "mode": mode,
                "record_count": len(records),
            }))

            with engine.connect() as conn:
                # Clear table if replace mode
                if mode == "replace":
                    conn.execute(text(f"DELETE FROM {table_name}"))
                    traces.append(self._trace("table_cleared", {"table": table_name}))

                # Prepare records with audit fields and JSON serialization
                prepared = []
                for record in records:
                    row = self._prepare_record(record, table_name)
                    prepared.append(row)

                # Bulk insert
                if prepared:
                    conn.execute(table.insert(), prepared)
                    conn.commit()

            traces.append(self._trace("write_complete", {"rows_written": len(prepared)}))

            return ToolResult(
                success=True,
                data={"rows_written": len(prepared)},
                row_count=len(prepared),
                decision_trace=traces,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            return ToolResult(
                success=False,
                error=str(e),
                decision_trace=traces,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _get_table(self, table_name: str):
        """Get SQLAlchemy table object by name."""
        tables = {
            "normalized_assets": normalized_assets,
            "normalized_vulns": normalized_vulns,
            "merge_decisions": merge_decisions,
            "dq_issues": dq_issues,
            "daily_summaries": daily_summaries,
        }
        return tables.get(table_name)

    def _prepare_record(self, record: dict, table_name: str) -> dict:
        """
        Prepare a record for database insertion.

        - Serialize lists/dicts to JSON
        - Add audit timestamps
        - Convert booleans to integers for SQLite
        """
        row = dict(record)

        # JSON-serialize complex fields
        json_fields = {
            "normalized_assets": ["sources", "source_ids"],
            "normalized_vulns": ["sources", "source_vuln_ids"],
            "merge_decisions": ["source_records", "resolutions", "confidence_breakdown"],
            "daily_summaries": ["vulnerabilities"],
        }

        for field in json_fields.get(table_name, []):
            if field in row and row[field] is not None:
                if isinstance(row[field], (list, dict)):
                    row[field] = to_json(row[field])

        # Add audit timestamps
        if "_created_at" in self._get_table(table_name).columns.keys():
            if "_created_at" not in row:
                row["_created_at"] = now_iso()
            row["_updated_at"] = now_iso()

        # Convert booleans to integers for SQLite
        for key, value in row.items():
            if isinstance(value, bool):
                row[key] = 1 if value else 0

        return row
