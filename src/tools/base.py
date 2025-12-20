"""
Base tool interface and registry.

Design decisions:
- Tools are simple classes with execute() method
- Each tool declares its name, description, inputs, outputs
- Tools emit structured results including decision traces
- Registry allows dynamic tool discovery from manifest

This pattern enables:
1. Agent can introspect available tools
2. Tools are testable in isolation
3. New tools can be added without changing orchestrator
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import yaml
from pathlib import Path


@dataclass
class ToolResult:
    """
    Standardized result from tool execution.

    Every tool returns this structure so the orchestrator
    knows what to expect and can log/trace uniformly.
    """
    success: bool
    data: Any = None
    error: str | None = None
    row_count: int = 0
    decision_trace: list[dict] = field(default_factory=list)
    dq_issues: list[dict] = field(default_factory=list)
    execution_time_ms: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "success": self.success,
            "data": self.data,
            "error": self.error,
            "row_count": self.row_count,
            "decision_trace": self.decision_trace,
            "dq_issues": self.dq_issues,
            "execution_time_ms": self.execution_time_ms,
            "timestamp": self.timestamp,
        }


class BaseTool(ABC):
    """
    Abstract base class for all agent tools.

    Subclasses must implement:
    - name: Unique identifier
    - description: What the tool does
    - execute(**kwargs): The actual work
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique tool identifier matching manifest."""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Human-readable description of tool purpose."""
        pass

    @abstractmethod
    def execute(self, **kwargs) -> ToolResult:
        """
        Execute the tool with given parameters.

        Returns ToolResult with success status, data, and traces.
        """
        pass

    def _trace(self, action: str, details: dict) -> dict:
        """Create a decision trace entry."""
        return {
            "tool": self.name,
            "action": action,
            "details": details,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }


class ToolRegistry:
    """
    Registry of available tools.

    The orchestrator uses this to discover and invoke tools.
    Tools can be registered programmatically or loaded from manifest.
    """

    def __init__(self):
        self._tools: dict[str, BaseTool] = {}

    def register(self, tool: BaseTool) -> None:
        """Register a tool instance."""
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool | None:
        """Get a tool by name."""
        return self._tools.get(name)

    def list_tools(self) -> list[str]:
        """List all registered tool names."""
        return list(self._tools.keys())

    def get_tool_info(self) -> list[dict]:
        """Get info about all registered tools."""
        return [
            {"name": t.name, "description": t.description}
            for t in self._tools.values()
        ]

    @classmethod
    def from_manifest(cls, manifest_path: Path | str) -> "ToolRegistry":
        """
        Create registry from manifest YAML.

        Note: This only loads tool metadata from manifest.
        Actual tool instances must be registered separately.
        """
        registry = cls()
        path = Path(manifest_path)
        if path.exists():
            with open(path) as f:
                manifest = yaml.safe_load(f)
                # Manifest tools section is informational
                # Actual tool classes are registered programmatically
        return registry


def create_default_registry() -> ToolRegistry:
    """
    Create registry with all default tools.

    This is the main entry point for getting a fully-loaded registry.
    Import here to avoid circular dependencies.
    """
    from src.tools.file_reader import FileReaderTool
    from src.tools.db_loader import DBLoaderTool
    from src.tools.normalizer import NormalizerTool
    from src.tools.deduplicator import DeduplicatorTool
    from src.tools.merger import MergerTool
    from src.tools.summarizer import SummarizerTool
    from src.tools.db_writer import DBWriterTool

    registry = ToolRegistry()
    registry.register(FileReaderTool())
    registry.register(DBLoaderTool())
    registry.register(NormalizerTool())
    registry.register(DeduplicatorTool())
    registry.register(MergerTool())
    registry.register(SummarizerTool())
    registry.register(DBWriterTool())

    return registry
