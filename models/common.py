"""
Common models shared across the Security Agent.

These models handle cross-cutting concerns like data quality tracking,
merge decisions, and pipeline execution traces.
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class DataQualityIssueType(str, Enum):
    """Types of data quality issues that can be detected."""

    MISSING_FIELD = "missing_field"
    INVALID_FORMAT = "invalid_format"
    CONFLICT = "conflict"
    DUPLICATE = "duplicate"
    STALE_DATA = "stale_data"
    OWNER_MISMATCH = "owner_mismatch"
    HOSTNAME_MISMATCH = "hostname_mismatch"


class DataQualityIssue(BaseModel):
    """
    Represents a data quality issue detected during processing.

    These are tracked for reporting and can trigger alerts when
    thresholds are exceeded.
    """

    issue_id: UUID = Field(default_factory=uuid4)
    issue_type: DataQualityIssueType
    entity_type: str  # "asset" or "vulnerability"
    entity_id: str | None = None
    field_name: str | None = None
    source: str
    description: str
    severity: str = "warning"  # "info", "warning", "error"
    detected_at: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        json_encoders = {
            UUID: str,
            datetime: lambda v: v.isoformat(),
        }


class MergeDecision(BaseModel):
    """
    Records a merge decision made by the agent.

    This provides the audit trail for understanding why
    particular field values were chosen during deduplication.
    """

    decision_id: UUID = Field(default_factory=uuid4)
    entity_type: str  # "asset" or "vulnerability"
    entity_id: UUID
    field_name: str
    chosen_value: Any
    source_values: dict[str, Any]  # source -> value
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str  # LLM-generated explanation
    rule_applied: str | None = None  # Which rule triggered this decision
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class PipelineStepStatus(str, Enum):
    """Status of a pipeline step."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class PipelineTrace(BaseModel):
    """
    Trace of a single step in the pipeline.

    Used for debugging, auditing, and explaining agent behavior.
    """

    trace_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    step_name: str
    tool_name: str
    status: PipelineStepStatus = PipelineStepStatus.PENDING
    inputs: dict[str, Any] = Field(default_factory=dict)
    outputs: dict[str, Any] = Field(default_factory=dict)
    reasoning: str | None = None  # LLM explanation of why this step was taken
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None

    @property
    def duration_seconds(self) -> float | None:
        """Calculate step duration if both timestamps are set."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None


class PipelineRun(BaseModel):
    """
    Represents a complete pipeline execution.

    Contains all traces and decisions made during a run,
    enabling full explainability and reproducibility analysis.
    """

    run_id: UUID = Field(default_factory=uuid4)
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: datetime | None = None
    status: PipelineStepStatus = PipelineStepStatus.PENDING

    # Execution traces
    traces: list[PipelineTrace] = Field(default_factory=list)
    merge_decisions: list[MergeDecision] = Field(default_factory=list)
    data_quality_issues: list[DataQualityIssue] = Field(default_factory=list)

    # Summary statistics
    assets_processed: int = 0
    vulnerabilities_processed: int = 0
    merges_performed: int = 0

    # Error handling
    error_message: str | None = None

    def add_trace(self, trace: PipelineTrace) -> None:
        """Add a trace to this run."""
        trace.run_id = self.run_id
        self.traces.append(trace)

    def mark_completed(self) -> None:
        """Mark the run as completed."""
        self.completed_at = datetime.utcnow()
        self.status = PipelineStepStatus.COMPLETED

    def mark_failed(self, error: str) -> None:
        """Mark the run as failed with an error message."""
        self.completed_at = datetime.utcnow()
        self.status = PipelineStepStatus.FAILED
        self.error_message = error


class DataQualityMetrics(BaseModel):
    """
    Aggregated data quality metrics for reporting.

    Provides a dashboard view of data health across the system.
    """

    computed_at: datetime = Field(default_factory=datetime.utcnow)

    # Asset metrics
    total_assets: int = 0
    active_assets: int = 0
    assets_missing_owner: int = 0
    assets_missing_business_unit: int = 0

    # Vulnerability metrics
    total_vulnerabilities: int = 0
    open_vulnerabilities: int = 0
    resolved_vulnerabilities: int = 0
    critical_open: int = 0
    high_open: int = 0

    # Merge quality
    total_merges: int = 0
    high_confidence_merges: int = 0  # confidence >= 0.8
    low_confidence_merges: int = 0   # confidence < 0.5

    # Issues by type
    issues_by_type: dict[str, int] = Field(default_factory=dict)

    # Percentages for quick dashboarding
    @property
    def pct_assets_missing_owner(self) -> float:
        if self.total_assets == 0:
            return 0.0
        return (self.assets_missing_owner / self.total_assets) * 100

    @property
    def pct_high_confidence(self) -> float:
        if self.total_merges == 0:
            return 100.0
        return (self.high_confidence_merges / self.total_merges) * 100
