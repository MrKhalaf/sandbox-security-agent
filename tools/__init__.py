"""
Agent Tools for the Security Agent.

Tools are modular, self-contained units of functionality that the agent
can invoke to perform specific tasks. Each tool has a defined contract
(inputs/outputs) and produces traces for explainability.
"""

from tools.base import BaseTool, ToolResult, ToolRegistry
from tools.file_reader import FileReaderTool
from tools.db_loader import DBLoaderTool
from tools.normalizer import NormalizerTool
from tools.merger import MergerTool
from tools.scorer import ScorerTool
from tools.summarizer import SummarizerTool
from tools.dq_reporter import DQReporterTool

__all__ = [
    "BaseTool",
    "ToolResult",
    "ToolRegistry",
    "FileReaderTool",
    "DBLoaderTool",
    "NormalizerTool",
    "MergerTool",
    "ScorerTool",
    "SummarizerTool",
    "DQReporterTool",
]
