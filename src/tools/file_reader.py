"""
FileReader tool for CSV ingestion.

Reads CSV files and returns structured data as list of dicts.
Handles common CSV parsing issues (encoding, missing values, etc.)
"""

import csv
import time
from pathlib import Path
from typing import Any

from src.tools.base import BaseTool, ToolResult


class FileReaderTool(BaseTool):
    """
    Reads CSV files and returns records as list of dictionaries.

    Key behaviors:
    - Auto-detects delimiter (comma, semicolon, tab)
    - Strips whitespace from values
    - Converts empty strings to None
    - Preserves original column names
    """

    @property
    def name(self) -> str:
        return "file_reader"

    @property
    def description(self) -> str:
        return "Reads CSV files and returns structured data"

    def execute(
        self,
        file_path: str | Path,
        file_type: str = "csv",
        **kwargs
    ) -> ToolResult:
        """
        Read a file and return its contents as structured data.

        Args:
            file_path: Path to the file to read
            file_type: Type of file (currently only 'csv' supported)

        Returns:
            ToolResult with data as list[dict]
        """
        start_time = time.time()
        traces = []
        dq_issues = []

        try:
            path = Path(file_path)

            if not path.exists():
                return ToolResult(
                    success=False,
                    error=f"File not found: {file_path}",
                    execution_time_ms=(time.time() - start_time) * 1000,
                )

            traces.append(self._trace("read_start", {"path": str(path), "type": file_type}))

            if file_type == "csv":
                records = self._read_csv(path, traces, dq_issues)
            else:
                return ToolResult(
                    success=False,
                    error=f"Unsupported file type: {file_type}",
                    execution_time_ms=(time.time() - start_time) * 1000,
                )

            traces.append(self._trace("read_complete", {"row_count": len(records)}))

            return ToolResult(
                success=True,
                data=records,
                row_count=len(records),
                decision_trace=traces,
                dq_issues=dq_issues,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            return ToolResult(
                success=False,
                error=str(e),
                decision_trace=traces,
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _read_csv(
        self,
        path: Path,
        traces: list[dict],
        dq_issues: list[dict]
    ) -> list[dict]:
        """Read CSV file with auto-detection of delimiter."""
        # Detect delimiter by sampling first line
        with open(path, "r", encoding="utf-8") as f:
            sample = f.readline()
            delimiter = self._detect_delimiter(sample)

        traces.append(self._trace("delimiter_detected", {"delimiter": repr(delimiter)}))

        records = []
        with open(path, "r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f, delimiter=delimiter)
            for row_num, row in enumerate(reader, start=1):
                # Clean up values
                cleaned = {}
                for key, value in row.items():
                    if value is not None:
                        value = value.strip()
                        if value == "":
                            value = None
                    cleaned[key] = value

                # Track empty rows as DQ issue
                if all(v is None for v in cleaned.values()):
                    dq_issues.append({
                        "type": "empty_row",
                        "row": row_num,
                        "file": str(path),
                    })
                    continue

                records.append(cleaned)

        return records

    def _detect_delimiter(self, sample: str) -> str:
        """Auto-detect CSV delimiter from sample line."""
        delimiters = [",", ";", "\t", "|"]
        counts = {d: sample.count(d) for d in delimiters}
        # Return delimiter with highest count, default to comma
        return max(counts, key=counts.get) if max(counts.values()) > 0 else ","
