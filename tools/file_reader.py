"""
FileReader tool for ingesting CSV data files.

This tool reads CSV files and returns structured data that can be
processed by downstream tools. It handles common CSV issues like
encoding and empty values.
"""

import csv
from pathlib import Path
from typing import Any

from tools.base import BaseTool, ToolResult


class FileReaderTool(BaseTool):
    """
    Reads CSV files and returns structured data.

    Inputs:
        path: Path to the CSV file
        encoding: File encoding (default: utf-8)

    Outputs:
        data: List of dictionaries (one per row)
        columns: List of column names
        row_count: Number of rows read
    """

    name = "file_reader"
    description = "Reads CSV files and returns structured row data"

    async def execute(
        self,
        path: str,
        encoding: str = "utf-8",
        **kwargs
    ) -> ToolResult:
        """Read a CSV file and return its contents."""
        file_path = Path(path)

        if not file_path.exists():
            return ToolResult.fail(f"File not found: {path}")

        if not file_path.suffix.lower() == ".csv":
            return ToolResult.fail(f"Expected CSV file, got: {file_path.suffix}")

        try:
            rows: list[dict[str, Any]] = []

            with open(file_path, "r", encoding=encoding) as f:
                reader = csv.DictReader(f)
                columns = reader.fieldnames or []

                for row in reader:
                    # Clean up empty strings to None
                    cleaned_row = {
                        k: (v if v and v.strip() else None)
                        for k, v in row.items()
                    }
                    rows.append(cleaned_row)

            return ToolResult.ok(
                data=rows,
                columns=columns,
                row_count=len(rows),
                file_path=str(file_path.absolute()),
            )

        except csv.Error as e:
            return ToolResult.fail(f"CSV parsing error: {e}")
        except UnicodeDecodeError as e:
            return ToolResult.fail(f"Encoding error (try different encoding): {e}")
