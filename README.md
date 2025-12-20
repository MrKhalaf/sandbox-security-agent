# Security Agent

An AI-powered agent that autonomously ingests, normalizes, deduplicates, and serves enterprise vulnerability and asset data from multiple security scanners.

## Problem Statement

Enterprise security teams struggle with fragmented asset and vulnerability data across multiple scanning tools (Qualys, Tenable, etc.) and internal systems (CMDB). This agent consolidates data from these sources into a unified, trustworthy view and exposes it via a REST API for dashboards and automated workflows.

## Quick Start

### Using Docker (Recommended)

```bash
# Clone and enter the repository
git clone <repository-url>
cd sandbox-security-agent

# Start the API server
docker-compose up security-agent

# Access the API
curl http://localhost:8000/health
curl http://localhost:8000/api/v1/summary
```

### Using Python

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run the pipeline (prints summary to console)
python run.py

# Or start the API server
python run.py --serve
```

### API Documentation

Once running, visit:
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Agent Core                                │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────┐  │
│  │   Planner    │  │   Executor   │  │   Reasoning Engine    │  │
│  │  (LLM-based) │  │ (Tool calls) │  │  (Explanations/DQ)    │  │
│  └──────────────┘  └──────────────┘  └───────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
┌───────────────┐    ┌───────────────┐    ┌───────────────┐
│  Ingestion    │    │  Processing   │    │   Serving     │
│    Tools      │    │    Tools      │    │    Tools      │
├───────────────┤    ├───────────────┤    ├───────────────┤
│ • FileReader  │    │ • Normalizer  │    │ • APIServer   │
│ • DBLoader    │    │ • Merger      │    │ • Summarizer  │
│               │    │ • Scorer      │    │ • DQReporter  │
└───────────────┘    └───────────────┘    └───────────────┘
```

## Key Features

### 1. Multi-Source Ingestion
- **Qualys Assets** (CSV): Scanner-detected hosts with OS and owner
- **CMDB Assets** (SQLite): Authoritative organizational data
- **Qualys Vulnerabilities** (CSV): Findings with severity 1-5
- **Tenable Vulnerabilities** (CSV): Findings with CVSS/VPR scores

### 2. Intelligent Normalization
- Transforms source-specific schemas to unified models
- Configurable field mappings (see `config/agent_manifest.yaml`)
- Detects data quality issues during transformation

### 3. Conflict Resolution with Explainability
- **Precedence Rules**: CMDB wins for organizational data, scanners for technical data
- **Merge Confidence**: Scores based on source agreement (0-1)
- **Audit Trail**: Every merge decision logged with reasoning

```python
# Example merge decision
{
  "field": "owner_email",
  "chosen_value": "alice@acme.com",
  "source_values": {"qualys": "scanner@acme.com", "cmdb": "alice@acme.com"},
  "reasoning": "CMDB is authoritative for ownership records"
}
```

### 4. Severity Normalization

| Source | Input | Unified (1-5) |
|--------|-------|---------------|
| Qualys | 1-5 | Direct |
| Tenable CVSS 9.0-10.0 | → | 5 (Critical) |
| Tenable CVSS 7.0-8.9 | → | 4 (High) |
| Tenable CVSS 4.0-6.9 | → | 3 (Medium) |
| Tenable CVSS 0.1-3.9 | → | 2 (Low) |

### 5. Executive Summaries
Top 10 unresolved vulnerabilities per business unit, sorted by:
1. Severity (descending)
2. Recency (most recent first)
3. Asset criticality (high-value targets first)

### 6. Data Quality Metrics
- Missing field percentages
- Merge confidence distribution
- Stale asset detection
- Issue tracking by type

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check with agent status |
| GET | `/api/v1/summary` | Top 10 vulns per all BUs |
| GET | `/api/v1/summary/{bu}` | Top 10 for specific BU |
| GET | `/api/v1/assets` | List assets (filterable) |
| GET | `/api/v1/assets/{id}` | Asset with its vulnerabilities |
| GET | `/api/v1/vulnerabilities` | List vulnerabilities |
| GET | `/api/v1/alerts` | BUs exceeding thresholds |
| GET | `/api/v1/dq-metrics` | Data quality dashboard |
| GET | `/api/v1/traces/{run_id}` | Pipeline execution trace |
| POST | `/api/v1/run` | Trigger new pipeline run |

### Example Responses

**GET /api/v1/summary/ENG**
```json
{
  "business_unit": "ENG",
  "total_assets": 3,
  "total_open_vulns": 5,
  "critical_count": 1,
  "high_count": 2,
  "top_vulnerabilities": [
    {
      "cve": "CVE-2023-99999",
      "severity": 5,
      "cvss": 9.8,
      "asset_fqdn": "db-01.acme.local",
      "days_open": 3
    }
  ]
}
```

**GET /api/v1/dq-metrics**
```json
{
  "total_assets": 8,
  "active_assets": 7,
  "pct_assets_missing_owner": 0.0,
  "total_vulnerabilities": 10,
  "open_vulnerabilities": 8,
  "pct_high_confidence": 85.0
}
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ANTHROPIC_API_KEY` | API key for Claude (optional, enables LLM features) | None |
| `LOG_LEVEL` | Logging verbosity | INFO |

### Agent Manifest

The agent's behavior is configured in `config/agent_manifest.yaml`:

```yaml
merge_rules:
  assets:
    business_unit:
      precedence: [cmdb]
      reason: "CMDB is authoritative for organizational structure"
    owner_email:
      precedence: [cmdb, qualys]
      reason: "CMDB for ownership, Qualys as fallback"
```

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest tests/test_merger.py -v

# Using Docker
docker-compose run --rm tests
```

## Project Structure

```
sandbox-security-agent/
├── agent/                 # Agent core
│   ├── orchestrator.py    # Main pipeline coordinator
│   └── llm.py             # Claude API integration
├── tools/                 # Agent tools
│   ├── file_reader.py     # CSV ingestion
│   ├── db_loader.py       # SQLite operations
│   ├── normalizer.py      # Schema transformation
│   ├── merger.py          # Deduplication logic
│   ├── scorer.py          # Derived fields
│   ├── summarizer.py      # Top N per BU
│   └── dq_reporter.py     # Quality metrics
├── models/                # Pydantic schemas
│   ├── asset.py           # Asset models
│   ├── vulnerability.py   # Vulnerability models
│   └── common.py          # Shared models
├── api/                   # FastAPI application
│   └── main.py            # Routes and app config
├── config/
│   └── agent_manifest.yaml # Agent configuration
├── data/                  # Seed data files
├── tests/                 # Test suite
├── run.py                 # CLI entry point
├── Dockerfile
└── docker-compose.yaml
```

## Design Decisions & Trade-offs

### Why Deterministic Core + Optional LLM?

**Decision**: The pipeline uses deterministic rules for data processing, with LLM integration for planning and explanations.

**Rationale**:
- Security data requires reproducible, auditable outcomes
- LLMs introduce non-determinism that's hard to audit at scale
- Deterministic rules are faster and don't incur API costs
- LLM adds value for edge case reasoning and human-readable explanations

### Why SQLite?

**Decision**: Use SQLite instead of PostgreSQL or a cloud database.

**Rationale**:
- Zero configuration for evaluation
- Single file, easy to inspect and debug
- Sufficient for the data volumes in this exercise
- **Production upgrade path**: Swap to PostgreSQL with minimal changes (SQLAlchemy abstraction)

### Why MAX for Severity Conflicts?

**Decision**: When scanners disagree on severity, take the maximum.

**Rationale**:
- Conservative approach for security (assume worst case)
- If one scanner rates higher, there may be information the other lacks
- Easy to explain to stakeholders: "we take the most severe rating"

### Why CMDB Wins for Organizational Data?

**Decision**: CMDB is authoritative for business_unit and owner_email.

**Rationale**:
- CMDB is the system of record for organizational structure
- Scanners may detect outdated or incorrect ownership
- CMDB updates go through change management processes

## What I'd Do With Another Week

1. **LLM-Assisted Field Mapping**: Let the agent propose mappings for new data sources automatically
2. **Human-in-the-Loop**: Review queue for low-confidence merges requiring manual approval
3. **Incremental Processing**: Track file checksums, only reprocess changed data
4. **CVE Enrichment**: Fetch EPSS scores and known exploit data from external APIs
5. **Observability Dashboard**: Grafana integration for DQ metrics over time
6. **Webhook Notifications**: Alert on threshold violations via Slack/Teams
7. **Role-Based Access**: Restrict API access by business unit
8. **Historical Trending**: Track vulnerability counts over time for trend analysis

## License

MIT
