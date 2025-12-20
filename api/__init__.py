"""
FastAPI application for the Security Agent.

Exposes HTTP endpoints for:
- Vulnerability summaries per business unit
- Asset details with vulnerabilities
- Alerts for threshold violations
- Data quality metrics
- Pipeline execution triggers
"""

from api.main import create_app, app

__all__ = ["create_app", "app"]
