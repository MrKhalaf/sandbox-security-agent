# Security Agent

A hallucination-free AI agent that autonomously ingests, normalizes, deduplicates, and serves enterprise vulnerability and asset data from multiple security scanners.

**"If we can't cite it, we don't serve it."**

## Problem Statement

Enterprise security teams struggle with fragmented asset and vulnerability data across multiple scanning tools (Qualys, Tenable, etc.) and internal systems (CMDB). This agent consolidates data from these sources into a unified, trustworthy view and exposes it via a REST API for dashboards and automated workflows.

## Hallucination-Free Design

This agent implements a **hallucination-free architecture** based on [Cogent Security's principles](https://cogentsecurity.com/blog/building-hallucination-free-ai-agents):

### Key Principles

1. **Grounded in Your Data**: Every output value traces back to source data with citations
2. **Context-Aware by Design**: Explicit configuration, not LLM inference
3. **Guardrails That Stop Hallucinations**: Four-layer validation at every stage
4. **Transparency**: Complete provenance for every decision

### What This Means

| Old Approach | Hallucination-Free Approach |
|--------------|----------------------------|
| LLM generates execution plan | Deterministic planner from config |
| LLM writes merge explanations | Templates with source citations |
| LLM infers field mappings | Explicit config or statistical matching |
| LLM generates summaries | Templates with actual numbers |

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
┌─────────────────────────────────────────────────────────────────────────┐
│                   HALLUCINATION-FREE AGENT CORE                          │
│  ┌──────────────────┐  ┌──────────────────┐  ┌─────────────────────────┐│
│  │  Deterministic   │  │   Provenance     │  │    Guardrails           ││
│  │    Planner       │  │    Tracker       │  │  (4-Layer Validation)   ││
│  │  (Config-based)  │  │  (Every value)   │  │                         ││
│  └──────────────────┘  └──────────────────┘  └─────────────────────────┘│
└─────────────────────────────────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
┌───────────────┐    ┌───────────────┐    ┌───────────────┐
│  Ingestion    │    │  Processing   │    │   Serving     │
│    Tools      │    │    Tools      │    │    Tools      │
├───────────────┤    ├───────────────┤    ├───────────────┤
│ • FileReader  │    │ • Normalizer  │    │ • Summarizer  │
│ • DBLoader    │    │ • Merger      │    │ • DQReporter  │
│ • Guardrails  │    │ • Scorer      │    │ • APIServer   │
└───────────────┘    └───────────────┘    └───────────────┘
```

### Four-Layer Guardrails

```
┌─────────────────────────────────────────────────────────────┐
│ Layer 1: INPUT SANITIZATION                                  │
│ - Schema validation against expected formats                │
│ - Reject malformed/suspicious data                          │
│ - Normalize encodings and formats                           │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│ Layer 2: RELEVANCE FILTER                                    │
│ - Only process data matching known schemas                  │
│ - Flag unexpected fields for manual review                  │
│ - Require explicit mapping config for new sources           │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│ Layer 3: SOURCE VALIDATION                                   │
│ - Cross-check facts against internal systems                │
│ - Verify CVEs exist in NVD/vendor feeds                     │
│ - Confirm asset IDs resolve in CMDB                         │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│ Layer 4: OUTPUT REVIEW                                       │
│ - Every output field has provenance                         │
│ - Confidence scores based on data, not LLM                  │
│ - "If we can't cite it, we don't serve it"                  │
└─────────────────────────────────────────────────────────────┘
```

## Key Features

### 1. Multi-Source Ingestion
- **Qualys Assets** (CSV): Scanner-detected hosts with OS and owner
- **CMDB Assets** (SQLite): Authoritative organizational data
- **Qualys Vulnerabilities** (CSV): Findings with severity 1-5
- **Tenable Vulnerabilities** (CSV): Findings with CVSS/VPR scores

### 2. Provenance Tracking

Every field in every record tracks its source:

```python
# Example provenance for a merged field
{
  "field": "owner_email",
  "current_value": "alice@acme.com",
  "original_citation": {
    "source_type": "database",
    "source_name": "cmdb_assets",
    "record_id": "uuid-123",
    "field_name": "owner_email"
  },
  "transformation": "merged",
  "confidence": 0.95,
  "competing_values": {
    "cmdb": "alice@acme.com",
    "qualys": "scanner@acme.com"
  }
}
```

### 3. Grounded Explanations

Merge decisions use templates with actual data citations (not LLM-generated text):

```
Field 'owner_email' set to 'alice@acme.com' from cmdb.

Source values:
  - cmdb: alice@acme.com (CHOSEN)
  - qualys: scanner@acme.com

Rule: CMDB is authoritative for ownership records
Policy: config/agent_manifest.yaml:merge_rules.assets.owner_email
Confidence: 95%

This decision is deterministic and reproducible.
```

### 4. Statistical Baseline Inference

Missing values are inferred from data patterns (not LLM guessing):

```python
# Learn patterns from existing data
inference.learn_patterns(assets)

# Infer business unit from hostname prefix pattern
# "web-04.acme.local" → "ENG" (75% confidence based on data)
inferred_bu, provenance = inference.infer_business_unit("web-04.acme.local")
```

### 5. Severity Normalization

| Source | Input | Unified (1-5) |
|--------|-------|---------------|
| Qualys | 1-5 | Direct |
| Tenable CVSS 9.0-10.0 | → | 5 (Critical) |
| Tenable CVSS 7.0-8.9 | → | 4 (High) |
| Tenable CVSS 4.0-6.9 | → | 3 (Medium) |
| Tenable CVSS 0.1-3.9 | → | 2 (Low) |

### 6. Executive Summaries

Template-based summaries with actual verified numbers:

```
Security Vulnerability Summary
Generated: 2024-01-15T10:30:00Z

Overview:
- Total assets monitored: 100
- Active assets (seen in last 30 days): 95
- Total vulnerabilities tracked: 250
- Open vulnerabilities requiring attention: 180

Critical Findings:
- Critical severity: 15
- High severity: 45

All figures derived from source data. Use /api/v1/provenance for citations.
```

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
| GET | `/api/v1/provenance/{entity}/{id}/{field}` | Provenance for any field |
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

**GET /api/v1/provenance/asset/{id}/owner_email**
```json
{
  "entity_type": "asset",
  "entity_id": "uuid-123",
  "field": "owner_email",
  "current_value": "alice@acme.com",
  "provenance": {
    "source": "cmdb_assets",
    "source_id": "uuid-123",
    "original_field": "owner_email",
    "original_value": "alice@acme.com",
    "transformation": "direct",
    "confidence": 1.0
  },
  "competing_values": [
    {
      "source": "assets_qualys.csv",
      "row": 1,
      "value": "scanner@acme.com",
      "reason_not_chosen": "CMDB takes precedence"
    }
  ]
}
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ANTHROPIC_API_KEY` | API key for Claude (optional, post-hoc only) | None |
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

# Run specific test files
pytest tests/test_provenance.py -v  # Provenance tracking tests
pytest tests/test_guardrails.py -v  # Guardrail validation tests
pytest tests/test_grounded.py -v    # Grounded execution tests
pytest tests/test_agent.py -v       # Integration tests

# Using Docker
docker-compose run --rm tests
```

## Project Structure

```
sandbox-security-agent/
├── agent/                 # Agent core (hallucination-free)
│   ├── orchestrator.py    # Main pipeline coordinator
│   ├── provenance.py      # Provenance tracking system
│   ├── guardrails.py      # Four-layer validation
│   ├── grounded.py        # Deterministic planner, templates, inference
│   └── llm.py             # Optional LLM (post-hoc only)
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
│   ├── test_provenance.py # Provenance tracking tests
│   ├── test_guardrails.py # Guardrail validation tests
│   ├── test_grounded.py   # Grounded execution tests
│   └── ...
├── REDESIGN.md            # Detailed architecture documentation
├── run.py                 # CLI entry point
├── Dockerfile
└── docker-compose.yaml
```

## Design Decisions & Trade-offs

### Why Hallucination-Free?

**Decision**: Remove LLM from the critical data processing path.

**Rationale**:
- Security data requires reproducible, auditable outcomes
- LLMs can hallucinate facts, invent CVEs, or fabricate statistics
- Deterministic rules are faster, cheaper, and fully auditable
- Every output can be traced to source data with citations

### Why Provenance Tracking?

**Decision**: Every field tracks its source and transformation history.

**Rationale**:
- Enables "if we can't cite it, we don't serve it" principle
- Supports audit requirements for security compliance
- Allows confidence scoring based on data agreement
- Makes decisions explainable and reproducible

### Why Four-Layer Guardrails?

**Decision**: Validate data at input, relevance, source, and output stages.

**Rationale**:
- Defense in depth catches issues at multiple points
- Input validation prevents garbage in
- Source validation catches fabricated references
- Output validation ensures every served value is grounded

### Why Statistical Inference (Not LLM)?

**Decision**: Infer missing values from data patterns, not LLM guessing.

**Rationale**:
- Deterministic results based on actual data distribution
- Confidence scores reflect real data agreement
- No risk of plausible-sounding but wrong guesses
- Fully auditable inference method

### Why MAX for Severity Conflicts?

**Decision**: When scanners disagree on severity, take the maximum.

**Rationale**:
- Conservative approach for security (assume worst case)
- If one scanner rates higher, there may be information the other lacks
- Easy to explain: "we take the most severe rating"

### Why CMDB Wins for Organizational Data?

**Decision**: CMDB is authoritative for business_unit and owner_email.

**Rationale**:
- CMDB is the system of record for organizational structure
- Scanners may detect outdated or incorrect ownership
- CMDB updates go through change management processes

## Optional LLM Integration

LLM can be used for **post-hoc, non-critical** tasks:

```python
# LLM can SUMMARIZE verified data, but can't DECIDE anything
narrative = llm.summarize(
    template="Summarize these verified facts: {facts}",
    facts=verified_metrics,  # Only grounded data
    constraints=["Don't add information not in the facts"],
)
# Clearly labeled as AI-generated
response.ai_narrative = narrative
response.ai_narrative_disclaimer = "AI-generated summary of verified data"
```

## License

MIT
