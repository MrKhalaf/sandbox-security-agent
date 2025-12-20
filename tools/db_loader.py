"""
DBLoader tool for loading data from SQLite database.

This tool handles database operations including initializing the schema,
loading seed data, and querying tables.
"""

import sqlite3
from pathlib import Path
from typing import Any
from uuid import UUID

from tools.base import BaseTool, ToolResult


class DBLoaderTool(BaseTool):
    """
    Loads data from SQLite database.

    Inputs:
        db_path: Path to SQLite database file
        table: Table name to query (optional)
        query: Custom SQL query (optional)
        init_script: Path to SQL script to run on init (optional)

    Outputs:
        data: List of dictionaries (one per row)
        row_count: Number of rows returned
    """

    name = "db_loader"
    description = "Loads data from SQLite database tables"

    async def execute(
        self,
        db_path: str,
        table: str | None = None,
        query: str | None = None,
        init_script: str | None = None,
        **kwargs
    ) -> ToolResult:
        """Load data from the database."""
        try:
            db_file = Path(db_path)

            # Create parent directories if needed
            db_file.parent.mkdir(parents=True, exist_ok=True)

            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row

            # Run init script if provided
            if init_script:
                script_path = Path(init_script)
                if script_path.exists():
                    with open(script_path, "r") as f:
                        conn.executescript(f.read())
                    conn.commit()

            # Execute query
            cursor = conn.cursor()

            if query:
                cursor.execute(query)
            elif table:
                cursor.execute(f"SELECT * FROM {table}")
            else:
                return ToolResult.fail("Must provide either 'table' or 'query'")

            # Convert rows to dicts
            rows = [dict(row) for row in cursor.fetchall()]

            conn.close()

            return ToolResult.ok(
                data=rows,
                row_count=len(rows),
                db_path=db_path,
            )

        except sqlite3.Error as e:
            return ToolResult.fail(f"Database error: {e}")


class DBWriterTool(BaseTool):
    """
    Writes data to SQLite database.

    Supports upsert operations for idempotent writes.
    """

    name = "db_writer"
    description = "Writes data to SQLite database with upsert support"

    async def execute(
        self,
        db_path: str,
        table: str,
        data: list[dict],
        primary_key: str = "id",
        **kwargs
    ) -> ToolResult:
        """Write data to the database."""
        if not data:
            return ToolResult.ok(data=None, rows_affected=0)

        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            # Get columns from first row
            columns = list(data[0].keys())
            placeholders = ", ".join(["?" for _ in columns])
            column_names = ", ".join(columns)

            # Build upsert query
            update_clause = ", ".join([
                f"{col} = excluded.{col}"
                for col in columns if col != primary_key
            ])

            query = f"""
                INSERT INTO {table} ({column_names})
                VALUES ({placeholders})
                ON CONFLICT({primary_key}) DO UPDATE SET {update_clause}
            """

            rows_affected = 0
            for row in data:
                values = [
                    str(row[col]) if isinstance(row[col], UUID) else row[col]
                    for col in columns
                ]
                cursor.execute(query, values)
                rows_affected += cursor.rowcount

            conn.commit()
            conn.close()

            return ToolResult.ok(
                data=None,
                rows_affected=rows_affected,
            )

        except sqlite3.Error as e:
            return ToolResult.fail(f"Database write error: {e}")
