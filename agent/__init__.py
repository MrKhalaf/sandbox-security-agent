"""
Security Agent - AI-powered vulnerability data processing.

The agent orchestrates the end-to-end pipeline:
1. Ingests data from multiple sources
2. Normalizes to unified schemas
3. Merges and deduplicates records
4. Computes derived fields and summaries
5. Exposes results via API
"""

from agent.orchestrator import SecurityAgent
from agent.llm import LLMClient, LLMConfig

__all__ = ["SecurityAgent", "LLMClient", "LLMConfig"]
