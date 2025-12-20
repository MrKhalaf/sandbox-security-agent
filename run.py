#!/usr/bin/env python3
"""
Entry point for the Security Agent.

This script can be used to:
1. Run the pipeline standalone (python run.py)
2. Start the API server (python run.py --serve)
3. Run with custom data directory (python run.py --data-dir /path/to/data)
"""

import argparse
import asyncio
import sys
from pathlib import Path

import structlog


def configure_logging(level: str = "INFO"):
    """Configure structured logging."""
    import logging

    logging.basicConfig(
        format="%(message)s",
        level=getattr(logging, level.upper()),
        stream=sys.stdout,
    )

    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.dev.ConsoleRenderer()
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
    )


async def run_pipeline(data_dir: str, db_path: str):
    """Run the agent pipeline."""
    from agent import SecurityAgent

    logger = structlog.get_logger()
    logger.info("starting_pipeline", data_dir=data_dir, db_path=db_path)

    agent = SecurityAgent(data_dir=data_dir, db_path=db_path)
    run = await agent.run()

    logger.info(
        "pipeline_complete",
        run_id=str(run.run_id),
        status=run.status.value,
        assets=run.assets_processed,
        vulnerabilities=run.vulnerabilities_processed,
        merges=run.merges_performed,
    )

    # Print summary
    print("\n" + "=" * 60)
    print("SECURITY AGENT - PIPELINE COMPLETE")
    print("=" * 60)
    print(f"Run ID: {run.run_id}")
    print(f"Status: {run.status.value}")
    print(f"Assets processed: {run.assets_processed}")
    print(f"Vulnerabilities processed: {run.vulnerabilities_processed}")
    print(f"Merges performed: {run.merges_performed}")

    if agent.summaries:
        print("\nTop Vulnerabilities by Business Unit:")
        print("-" * 40)
        for bu, summary in agent.summaries.items():
            print(f"\n{bu}:")
            print(f"  Open: {summary.total_open_vulns} "
                  f"(Critical: {summary.critical_count}, High: {summary.high_count})")
            if summary.top_vulnerabilities:
                print("  Top issues:")
                for v in summary.top_vulnerabilities[:3]:
                    print(f"    - {v.cve} (severity {v.severity}) on {v.asset_fqdn}")

    if agent.metrics:
        print("\nData Quality Metrics:")
        print("-" * 40)
        print(f"  Assets missing owner: {agent.metrics.pct_assets_missing_owner:.1f}%")
        print(f"  High confidence merges: {agent.metrics.pct_high_confidence:.1f}%")

    return run


def serve(host: str, port: int):
    """Start the API server."""
    import uvicorn
    from api.main import app

    print(f"\nStarting Security Agent API server on http://{host}:{port}")
    print("API documentation available at:")
    print(f"  - Swagger UI: http://{host}:{port}/docs")
    print(f"  - ReDoc: http://{host}:{port}/redoc")
    print("\nPress Ctrl+C to stop\n")

    uvicorn.run(app, host=host, port=port)


def main():
    parser = argparse.ArgumentParser(
        description="Security Agent - AI-powered vulnerability data processing"
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the API server"
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="API server host (default: 0.0.0.0)"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="API server port (default: 8000)"
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="Directory containing data files (default: data)"
    )
    parser.add_argument(
        "--db-path",
        default="data/security.db",
        help="Path to SQLite database (default: data/security.db)"
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level (default: INFO)"
    )

    args = parser.parse_args()

    configure_logging(args.log_level)

    if args.serve:
        serve(args.host, args.port)
    else:
        asyncio.run(run_pipeline(args.data_dir, args.db_path))


if __name__ == "__main__":
    main()
