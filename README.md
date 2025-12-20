# Security Vulnerability Agent

An autonomous AI Agent that consolidates vulnerability data from multiple security scanners into a unified, trustworthy data service.

## Quick Start

### Option 1: Docker (Recommended)

```bash
# Build and run
docker compose up --build

# Access API at http://localhost:8000
# View docs at http://localhost:8000/docs
```

### Option 2: Local Python

```bash
# Install dependencies
pip install -e ".[dev]"

# Run the pipeline
python -m src.agent.cli run

# Start the API server
python -m src.agent.cli serve

# Or both at once
python -m src.agent.cli run --serve
```

## What It Does

This agent solves a common enterprise problem: **fragmented vulnerability data**. Security teams use multiple scanners (Qualys, Tenable, etc.) that produce overlapping, inconsistent data. This agent:

1. **Ingests** data from multiple sources (CSV files, SQL database)
2. **Normalizes** to a unified schema with derived fields
3. **Deduplicates** the same vulnerability seen by multiple scanners
4. **Merges** with deterministic conflict resolution and confidence scoring
5. **Summarizes** Top 10 critical vulnerabilities per business unit
6. **Serves** results via HTTP API

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/v1/summary` | All business units' Top 10 vulns |
| `GET /api/v1/summary/{bu}` | Single BU's Top 10 vulns |
| `GET /api/v1/assets/{id}` | Asset details + open vulns |
| `GET /api/v1/alerts` | BUs exceeding vuln thresholds |
| `GET /api/v1/dq-metrics` | Data quality metrics |
| `GET /api/v1/health` | Health check |

### Example Response

```bash
curl http://localhost:8000/api/v1/summary/ENG
```

```json
{
  "date": "2025-08-30",
  "business_unit": "ENG",
  "vulnerabilities": [
    {
      "id": "abc123",
      "cve_id": "CVE-2024-12345",
      "severity": 5,
      "severity_label": "CRITICAL",
      "cvss_score": 9.8,
      "asset_fqdn": "db-01.acme.local",
      "first_seen": "2025-08-27T10:00:00Z"
    }
  ],
  "total_open_vulns": 15,
  "critical_count": 3,
  "high_count": 7,
  "medium_count": 4,
  "low_count": 1
}
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Agent Orchestrator                        │
│  Reads manifest → Plans steps → Calls tools → Logs traces   │
└─────────────────────────┬───────────────────────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                      Tool Registry                           │
├──────────┬──────────┬───────────┬──────────┬────────────────┤
│FileReader│Normalizer│Deduplicator│ Merger  │   Summarizer   │
│DBLoader  │  Scorer  │  DBWriter │         │                │
└──────────┴──────────┴───────────┴──────────┴────────────────┘
                          │
┌─────────────────────────▼───────────────────────────────────┐
│                    SQLite Database                           │
│  normalized_assets │ normalized_vulns │ merge_decisions     │
│  dq_issues         │ daily_summaries  │ run_logs            │
└─────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

### 1. Tool-Based Architecture

The agent uses discrete **tools** rather than monolithic functions:
- Each tool has a clear contract (inputs, outputs, side effects)
- Tools are independently testable
- New capabilities = new tools, no core changes

### 2. Deterministic Merge Logic

Conflict resolution uses **explicit rules**, not ML:
- `first_seen`: Take earliest timestamp
- `last_seen`: Take latest timestamp
- `severity`: Prefer CVSS when available, else max
- `status`: Most recent timestamp wins

Why? Production systems need predictable, explainable behavior.

### 3. Confidence Scoring

Each merge produces a confidence score (0-1):

```
confidence = (source_agreement × 0.3) +
             (fqdn_match × 0.3) +
             (ip_match × 0.2) +
             (data_completeness × 0.2)
```

Low confidence (<0.7) triggers DQ issues for human review.

### 4. Severity Unification

Scanners use different scales:
- **Qualys**: 1-5 integer
- **Tenable**: CVSS 0-10 float

Unified mapping:
| CVSS | Unified | Label |
|------|---------|-------|
| 9.0+ | 5 | Critical |
| 7.0-8.9 | 4 | High |
| 4.0-6.9 | 3 | Medium |
| 0.1-3.9 | 2 | Low |
| 0 | 1 | Info |

### 5. Asset Criticality

Computed from business unit and recency:

```python
criticality = bu_weight × recency_factor

bu_weights = {"FIN": 1.0, "ENG": 0.8, "HR": 0.7, ...}
recency_factor = 1.0 → 0.5 over 90 days
```

## Manifest Configuration

The `manifest.yaml` defines:
- Available tools and their contracts
- Data source locations
- Field mappings (source → normalized)
- Derivation rules
- Merge policies
- Retry/timeout settings

This allows configuration changes without code modifications.

## Running Tests

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run all tests
pytest

# With coverage
pytest --cov=src --cov-report=html

# Specific test file
pytest tests/test_normalizer.py -v
```

## Project Structure

```
sandbox-security-agent/
├── src/
│   ├── agent/           # Orchestrator and CLI
│   ├── tools/           # Individual tool implementations
│   ├── api/             # FastAPI HTTP endpoints
│   ├── models/          # Pydantic schemas
│   └── utils/           # Database and helpers
├── tests/               # Test suite
├── data/                # CSV files and SQLite DB
├── manifest.yaml        # Agent configuration
├── Dockerfile           # Container build
└── docker-compose.yml   # Container orchestration
```

## Data Sources

The agent ingests from 4 sources:

| Source | Type | Key Fields |
|--------|------|------------|
| assets_qualys.csv | CSV | qid, hostname, ip, os, owner |
| cmdb_assets | SQLite | asset_id, fqdn, business_unit |
| vulns_qualys.csv | CSV | scanner_vuln_id, cve, severity |
| vulns_tenable.csv | CSV | plugin_id, cve, cvss, vpr, status |

## Explainability

Every merge decision is recorded:

```json
{
  "merged_vuln_id": "abc123",
  "match_key": "web-01.acme.local|CVE-2024-12345",
  "source_records": [...],
  "resolutions": [
    {
      "field": "severity",
      "chosen_value": 4,
      "reason": "from highest CVSS source",
      "cvss": 8.7
    }
  ],
  "confidence": 0.85,
  "confidence_breakdown": {...}
}
```

Query `merge_decisions` table to audit any merged record.

## What I'd Do With Another Week

1. **Learning Mappings**: Store field mappings in database, let agent suggest new mappings via LLM when schema changes

2. **Active Feedback Loop**: When confidence < threshold, queue records for human review. Feed corrections back to improve rules.

3. **Streaming Ingestion**: Support incremental updates (Kafka/webhooks) instead of batch CSV files

4. **Caching Layer**: Redis cache for API responses, invalidate on pipeline runs

5. **Observability Dashboard**: Grafana/Prometheus metrics for DQ trends, merge stats, pipeline duration

6. **Multi-tenancy**: Support multiple customers with isolated data and configs

7. **Scheduled Runs**: Cron-based pipeline execution with alerting on failures

## Tradeoffs

| Decision | Tradeoff |
|----------|----------|
| SQLite over Postgres | Simpler setup, but limits concurrent writes |
| Fixed pipeline over dynamic planning | More predictable, but less flexible |
| Python over Go | Faster development, but slower runtime |
| Deterministic rules over ML | Explainable, but requires manual tuning |

## License

MIT
