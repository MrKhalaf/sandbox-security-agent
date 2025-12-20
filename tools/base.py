"""
Base tool abstractions for the Security Agent.

The tool system provides:
1. A consistent interface for all agent capabilities
2. Automatic tracing and logging of tool invocations
3. Error handling and recovery
4. A registry for tool discovery

This is the foundation for the agent's tool-calling capabilities.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, TypeVar, Generic
from uuid import UUID, uuid4

from pydantic import BaseModel, Field
import structlog

from models.common import PipelineTrace, PipelineStepStatus

logger = structlog.get_logger()

T = TypeVar("T")


class ToolResult(BaseModel, Generic[T]):
    """
    Wrapper for tool execution results.

    Provides a consistent structure for success/failure handling
    and metadata about the execution.
    """

    success: bool = True
    data: Any = None  # The actual result data
    error: str | None = None
    execution_time_ms: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def ok(cls, data: Any, **metadata) -> "ToolResult":
        """Create a successful result."""
        return cls(success=True, data=data, metadata=metadata)

    @classmethod
    def fail(cls, error: str, **metadata) -> "ToolResult":
        """Create a failed result."""
        return cls(success=False, error=error, metadata=metadata)


class BaseTool(ABC):
    """
    Abstract base class for all agent tools.

    Tools are invoked by the agent to perform specific tasks.
    Each tool must define:
    - name: Unique identifier
    - description: What the tool does (used for agent planning)
    - execute(): The actual work

    Tools automatically create traces for auditing.
    """

    name: str = "base_tool"
    description: str = "Base tool - override this"

    def __init__(self):
        self.logger = structlog.get_logger().bind(tool=self.name)

    @abstractmethod
    async def execute(self, **kwargs) -> ToolResult:
        """
        Execute the tool with the given inputs.

        Returns:
            ToolResult containing the output or error
        """
        pass

    def create_trace(self, run_id: UUID, inputs: dict) -> PipelineTrace:
        """Create a trace entry for this tool invocation."""
        return PipelineTrace(
            run_id=run_id,
            step_name=f"Execute {self.name}",
            tool_name=self.name,
            status=PipelineStepStatus.RUNNING,
            inputs=inputs,
            started_at=datetime.utcnow(),
        )

    def complete_trace(
        self,
        trace: PipelineTrace,
        result: ToolResult,
        reasoning: str | None = None
    ) -> PipelineTrace:
        """Complete a trace with execution results."""
        trace.completed_at = datetime.utcnow()
        trace.status = (
            PipelineStepStatus.COMPLETED if result.success
            else PipelineStepStatus.FAILED
        )
        trace.outputs = {
            "success": result.success,
            "metadata": result.metadata,
        }
        if result.error:
            trace.error_message = result.error
        if reasoning:
            trace.reasoning = reasoning

        return trace

    async def run(
        self,
        run_id: UUID,
        reasoning: str | None = None,
        **kwargs
    ) -> tuple[ToolResult, PipelineTrace]:
        """
        Execute the tool with automatic tracing.

        This is the main entry point for tool invocation.
        It wraps execute() with tracing and error handling.
        """
        trace = self.create_trace(run_id, kwargs)
        start_time = datetime.utcnow()

        try:
            self.logger.info("tool_start", inputs=kwargs)
            result = await self.execute(**kwargs)

            # Calculate execution time
            end_time = datetime.utcnow()
            result.execution_time_ms = (end_time - start_time).total_seconds() * 1000

            self.logger.info(
                "tool_complete",
                success=result.success,
                execution_time_ms=result.execution_time_ms
            )

        except Exception as e:
            self.logger.error("tool_error", error=str(e))
            result = ToolResult.fail(str(e))

        trace = self.complete_trace(trace, result, reasoning)
        return result, trace


class ToolRegistry:
    """
    Registry for discovering and invoking tools.

    The agent uses this to find available tools and invoke them by name.
    """

    def __init__(self):
        self._tools: dict[str, BaseTool] = {}

    def register(self, tool: BaseTool) -> None:
        """Register a tool in the registry."""
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool | None:
        """Get a tool by name."""
        return self._tools.get(name)

    def list_tools(self) -> list[dict[str, str]]:
        """List all available tools with their descriptions."""
        return [
            {"name": tool.name, "description": tool.description}
            for tool in self._tools.values()
        ]

    def get_tool_descriptions(self) -> str:
        """Get formatted tool descriptions for agent prompts."""
        lines = ["Available tools:"]
        for tool in self._tools.values():
            lines.append(f"- {tool.name}: {tool.description}")
        return "\n".join(lines)
