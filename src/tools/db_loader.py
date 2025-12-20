"""
DBLoader tool for reading from SQLite database.

Reads tables or executes queries and returns structured data.
"""

import time
from pathlib import Path
from typing import Any

from sqlalchemy import text

from src.tools.base import BaseTool, ToolResult
from src.utils.database import get_engine, DEFAULT_DB_PATH


class DBLoaderTool(BaseTool):
    """
    Loads data from SQLite database tables.

    Key behaviors:
    - Can read entire tables or execute custom queries
    - Returns data as list of dictionaries
    - Uses connection pooling via SQLAlchemy
    """

    @property
    def name(self) -> str:
        return "db_loader"

    @property
    def description(self) -> str:
        return "Loads data from SQLite database tables"

    def execute(
        self,
        table_name: str | None = None,
        query: str | None = None,
        db_path: str | Path | None = None,
        **kwargs
    ) -> ToolResult:
        """
        Load data from database.

        Args:
            table_name: Name of table to read (reads all rows)
            query: Custom SQL query (overrides table_name)
            db_path: Path to SQLite database (optional, uses default)

        Returns:
            ToolResult with data as list[dict]
        """
        start_time = time.time()
        traces = []

        try:
            if not table_name and not query:
                return ToolResult(
                    success=False,
                    error="Either table_name or query must be provided",
                    execution_time_ms=(time.time() - start_time) * 1000,
                )

            engine = get_engine(db_path or DEFAULT_DB_PATH)

            if query:
                sql = query
                traces.append(self._trace("execute_query", {"query": query[:100]}))
            else:
                sql = f"SELECT * FROM {table_name}"
                traces.append(self._trace("read_table", {"table": table_name}))

            with engine.connect() as conn:
                result = conn.execute(text(sql))
                columns = result.keys()
                records = [dict(zip(columns, row)) for row in result.fetchall()]

            traces.append(self._trace("load_complete", {"row_count": len(records)}))

            return ToolResult(
                success=True,
                data=records,
                row_count=len(records),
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
