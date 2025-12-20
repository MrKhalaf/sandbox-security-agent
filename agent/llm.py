"""
LLM integration for the Security Agent.

This module provides the interface to Anthropic's Claude API for:
- Dynamic planning based on available data
- Generating human-readable explanations
- Handling ambiguous merge decisions
- Inferring field mappings for new data sources
"""

import os
from typing import Any
from pydantic import BaseModel
import structlog

logger = structlog.get_logger()


class LLMConfig(BaseModel):
    """Configuration for LLM integration."""

    model: str = "claude-sonnet-4-20250514"
    max_tokens: int = 1024
    temperature: float = 0.3  # Lower for more deterministic outputs
    api_key: str | None = None

    @classmethod
    def from_env(cls) -> "LLMConfig":
        """Load config from environment variables."""
        return cls(
            api_key=os.environ.get("ANTHROPIC_API_KEY"),
            model=os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-20250514"),
        )


class LLMClient:
    """
    Client for interacting with Claude API.

    This class handles all LLM interactions for the agent,
    providing a clean interface for various AI-assisted tasks.
    """

    def __init__(self, config: LLMConfig | None = None):
        self.config = config or LLMConfig.from_env()
        self._client = None
        self.logger = structlog.get_logger().bind(component="llm")

    def _get_client(self):
        """Lazy-load the Anthropic client."""
        if self._client is None:
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.config.api_key)
            except ImportError:
                self.logger.warning("anthropic package not installed, using mock")
                self._client = None
            except Exception as e:
                self.logger.warning(f"Failed to initialize Anthropic client: {e}")
                self._client = None
        return self._client

    async def generate_plan(
        self,
        available_tools: list[dict[str, str]],
        data_sources: list[str],
        objectives: list[str]
    ) -> list[dict[str, Any]]:
        """
        Generate an execution plan based on available tools and objectives.

        This is the core "agentic" capability - the LLM decides what
        steps to take to achieve the objectives.
        """
        client = self._get_client()

        if not client:
            # Fallback to default plan if no LLM available
            return self._default_plan()

        tools_desc = "\n".join([f"- {t['name']}: {t['description']}" for t in available_tools])
        sources_desc = ", ".join(data_sources)
        objectives_desc = "\n".join([f"- {o}" for o in objectives])

        prompt = f"""You are a security data processing agent. Given the available tools and data sources,
generate a step-by-step execution plan to achieve the objectives.

Available Tools:
{tools_desc}

Data Sources:
{sources_desc}

Objectives:
{objectives_desc}

Generate a JSON array of steps, where each step has:
- "step": step number
- "tool": tool name to use
- "description": what this step does
- "inputs": dict of input parameters
- "depends_on": list of step numbers this depends on (empty for parallel execution)

Focus on efficiency - parallelize where possible.
Output only the JSON array, no other text."""

        try:
            response = client.messages.create(
                model=self.config.model,
                max_tokens=self.config.max_tokens,
                temperature=self.config.temperature,
                messages=[{"role": "user", "content": prompt}]
            )

            # Parse the response
            import json
            content = response.content[0].text
            # Try to extract JSON from the response
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            plan = json.loads(content)
            self.logger.info("plan_generated", steps=len(plan))
            return plan

        except Exception as e:
            self.logger.error(f"Failed to generate plan: {e}")
            return self._default_plan()

    async def explain_merge_decision(
        self,
        field: str,
        source_values: dict[str, Any],
        chosen_value: Any,
        rule: str
    ) -> str:
        """
        Generate a human-readable explanation for a merge decision.

        This helps stakeholders understand why a particular value was chosen.
        """
        client = self._get_client()

        if not client:
            return f"Chose {field}={chosen_value} using rule: {rule}"

        sources_desc = ", ".join([f"{s}: {v}" for s, v in source_values.items()])

        prompt = f"""Explain this data merge decision in one clear sentence:

Field: {field}
Source Values: {sources_desc}
Chosen Value: {chosen_value}
Rule Applied: {rule}

Explain WHY this value was chosen in business terms a security analyst would understand."""

        try:
            response = client.messages.create(
                model=self.config.model,
                max_tokens=200,
                temperature=0.3,
                messages=[{"role": "user", "content": prompt}]
            )
            return response.content[0].text.strip()

        except Exception as e:
            self.logger.error(f"Failed to generate explanation: {e}")
            return f"Chose {field}={chosen_value} using rule: {rule}"

    async def infer_field_mapping(
        self,
        source_columns: list[str],
        target_schema: dict[str, str],
        sample_data: list[dict]
    ) -> dict[str, str]:
        """
        Infer field mappings from a new data source to the unified schema.

        This enables the agent to adapt to new data sources without
        explicit configuration.
        """
        client = self._get_client()

        if not client:
            # Return identity mapping for matching fields
            return {col: col for col in source_columns if col in target_schema}

        schema_desc = "\n".join([f"- {k}: {v}" for k, v in target_schema.items()])
        sample_str = str(sample_data[:3])  # First 3 rows as sample

        prompt = f"""Map columns from a source dataset to a target schema.

Source Columns: {source_columns}

Target Schema:
{schema_desc}

Sample Data:
{sample_str}

Generate a JSON object mapping source column names to target field names.
Only include mappings you're confident about. Output only JSON."""

        try:
            response = client.messages.create(
                model=self.config.model,
                max_tokens=500,
                temperature=0.2,
                messages=[{"role": "user", "content": prompt}]
            )

            import json
            content = response.content[0].text
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            return json.loads(content)

        except Exception as e:
            self.logger.error(f"Failed to infer mapping: {e}")
            return {col: col for col in source_columns if col in target_schema}

    async def generate_summary_narrative(
        self,
        metrics: dict[str, Any],
        top_issues: list[dict]
    ) -> str:
        """
        Generate an executive summary narrative from metrics.

        This creates a human-readable summary for stakeholders.
        """
        client = self._get_client()

        if not client:
            return self._default_narrative(metrics)

        prompt = f"""Generate a brief executive summary (2-3 sentences) of this security vulnerability report:

Metrics:
{metrics}

Top Issues:
{top_issues[:5]}

Write for a CISO who needs to quickly understand the current security posture.
Be specific about numbers and priorities."""

        try:
            response = client.messages.create(
                model=self.config.model,
                max_tokens=300,
                temperature=0.5,
                messages=[{"role": "user", "content": prompt}]
            )
            return response.content[0].text.strip()

        except Exception as e:
            self.logger.error(f"Failed to generate narrative: {e}")
            return self._default_narrative(metrics)

    def _default_plan(self) -> list[dict[str, Any]]:
        """Return the default execution plan when LLM is unavailable."""
        return [
            {
                "step": 1,
                "tool": "file_reader",
                "description": "Load Qualys assets",
                "inputs": {"path": "data/assets_qualys.csv"},
                "depends_on": []
            },
            {
                "step": 2,
                "tool": "db_loader",
                "description": "Load CMDB assets",
                "inputs": {"table": "cmdb_assets"},
                "depends_on": []
            },
            {
                "step": 3,
                "tool": "file_reader",
                "description": "Load Qualys vulnerabilities",
                "inputs": {"path": "data/vulns_qualys.csv"},
                "depends_on": []
            },
            {
                "step": 4,
                "tool": "file_reader",
                "description": "Load Tenable vulnerabilities",
                "inputs": {"path": "data/vulns_tenable.csv"},
                "depends_on": []
            },
            {
                "step": 5,
                "tool": "normalizer",
                "description": "Normalize all sources",
                "inputs": {},
                "depends_on": [1, 2, 3, 4]
            },
            {
                "step": 6,
                "tool": "merger",
                "description": "Merge assets and vulnerabilities",
                "inputs": {},
                "depends_on": [5]
            },
            {
                "step": 7,
                "tool": "scorer",
                "description": "Compute derived fields",
                "inputs": {},
                "depends_on": [6]
            },
            {
                "step": 8,
                "tool": "summarizer",
                "description": "Generate executive summary",
                "inputs": {"top_n": 10},
                "depends_on": [7]
            },
            {
                "step": 9,
                "tool": "dq_reporter",
                "description": "Compute data quality metrics",
                "inputs": {},
                "depends_on": [7]
            }
        ]

    def _default_narrative(self, metrics: dict[str, Any]) -> str:
        """Generate a default narrative without LLM."""
        total = metrics.get("total_vulnerabilities", 0)
        open_v = metrics.get("open_vulnerabilities", 0)
        critical = metrics.get("critical_open", 0)

        return (
            f"Security scan identified {total} vulnerabilities across the enterprise, "
            f"with {open_v} currently open. {critical} critical vulnerabilities require "
            f"immediate attention. Review the Top 10 list per business unit for prioritization."
        )
