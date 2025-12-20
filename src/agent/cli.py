"""
CLI entry point for the security agent.

Usage:
    python -m src.agent.cli run          # Run the pipeline
    python -m src.agent.cli serve        # Start the API server
    python -m src.agent.cli run --serve  # Run pipeline then start server
"""

import argparse
import sys


def main():
    parser = argparse.ArgumentParser(
        description="Security Vulnerability Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    # Run the data pipeline
    python -m src.agent.cli run

    # Run pipeline with custom data directory
    python -m src.agent.cli run --data-dir ./my-data

    # Start the API server
    python -m src.agent.cli serve

    # Run pipeline then start server
    python -m src.agent.cli run --serve
        """
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Run command
    run_parser = subparsers.add_parser("run", help="Run the data pipeline")
    run_parser.add_argument(
        "--manifest",
        type=str,
        default="manifest.yaml",
        help="Path to agent manifest file"
    )
    run_parser.add_argument(
        "--data-dir",
        type=str,
        default="data",
        help="Path to data directory containing CSV files"
    )
    run_parser.add_argument(
        "--serve",
        action="store_true",
        help="Start API server after pipeline completes"
    )
    run_parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="API server host"
    )
    run_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="API server port"
    )

    # Serve command
    serve_parser = subparsers.add_parser("serve", help="Start the API server")
    serve_parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="API server host"
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="API server port"
    )
    serve_parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload for development"
    )

    args = parser.parse_args()

    if args.command == "run":
        from src.agent.orchestrator import run_agent

        print("=" * 60)
        print("Security Vulnerability Agent - Pipeline Run")
        print("=" * 60)

        result = run_agent(
            manifest_path=args.manifest,
            data_dir=args.data_dir,
        )

        if result.success:
            print("\n" + "=" * 60)
            print("Pipeline completed successfully!")
            print("=" * 60)
            print(f"Run ID: {result.run_id}")
            print(f"Duration: {result.duration_ms:.0f}ms")
            print(f"Steps: {len(result.steps_executed)}")
            print("\nMetrics:")
            for key, value in result.metrics.items():
                print(f"  {key}: {value}")

            if args.serve:
                print("\nStarting API server...")
                _start_server(args.host, args.port, reload=False)
        else:
            print("\n" + "=" * 60)
            print("Pipeline failed!")
            print("=" * 60)
            print(f"Error: {result.error}")
            print(f"Steps completed: {result.steps_executed}")
            sys.exit(1)

    elif args.command == "serve":
        print("=" * 60)
        print("Security Vulnerability Agent - API Server")
        print("=" * 60)
        _start_server(args.host, args.port, args.reload)

    else:
        parser.print_help()
        sys.exit(1)


def _start_server(host: str, port: int, reload: bool = False):
    """Start the uvicorn server."""
    import uvicorn
    uvicorn.run(
        "src.api.main:app",
        host=host,
        port=port,
        reload=reload,
    )


if __name__ == "__main__":
    main()
