# Security Agent Implementation Plan

## Overview

This document outlines the implementation of an AI-powered security agent that autonomously ingests, normalizes, deduplicates, and serves enterprise vulnerability and asset data.

## Architecture Decision: Aggressive AI Agent

Rather than a purely deterministic pipeline, this implementation uses an **LLM-powered agent** that:

1. **Plans dynamically**: The agent analyzes inputs and determines execution order
2. **Explains decisions**: Every merge, normalization, and conflict resolution includes LLM-generated reasoning
3. **Handles ambiguity**: When confidence is low, the agent reasons through the decision
4. **Learns mappings**: Schema mappings are LLM-inferred, not hardcoded

### Why This Approach?

- **Adaptability**: New data sources can be onboarded with minimal code changes
- **Explainability**: Stakeholders get human-readable explanations, not just confidence scores
- **Edge case handling**: LLM can reason about unusual scenarios deterministic rules would miss
- **Future-proofing**: As data formats evolve, the agent adapts

### Trade-offs Acknowledged

- **Non-determinism**: Same input may produce slightly different explanations (but same data decisions via structured output)
- **Latency**: LLM calls add time (mitigated by batching and caching)
- **Cost**: Token usage (mitigated by using smaller models for routine tasks)

## Component Architecture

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
│ • Validator   │    │ • Deduplicator│    │ • DQReporter  │
└───────────────┘    │ • Scorer      │    └───────────────┘
                     └───────────────┘
```

## Data Flow

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│   Qualys    │   │   Tenable   │   │    CMDB     │   │   Future    │
│   Assets    │   │   Vulns     │   │   Assets    │   │   Sources   │
└──────┬──────┘   └──────┬──────┘   └──────┬──────┘   └──────┬──────┘
       │                 │                 │                 │
       ▼                 ▼                 ▼                 ▼
┌─────────────────────────────────────────────────────────────────┐
│                     Ingestion Layer                              │
│   • Schema detection (LLM-assisted)                             │
│   • Validation & type coercion                                  │
│   • Source tagging                                              │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Normalization Layer                            │
│   • Field mapping (LLM-inferred or configured)                  │
│   • Value transformation (dates, severities, etc.)              │
│   • Derived field computation                                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Merge Layer                                 │
│   • Entity resolution (FQDN + IP matching)                      │
│   • Conflict resolution with LLM reasoning                      │
│   • Confidence scoring                                          │
│   • Audit trail generation                                      │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Unified Data Store                            │
│   • Normalized assets                                           │
│   • Normalized vulnerabilities                                  │
│   • Merge decisions & traces                                    │
│   • DQ metrics                                                  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                       API Layer                                  │
│   GET /summary              GET /assets/{id}                    │
│   GET /summary/{bu}         GET /vulnerabilities                │
│   GET /alerts               GET /dq-metrics                     │
│   GET /traces/{run_id}                                          │
└─────────────────────────────────────────────────────────────────┘
```

## Normalized Schemas

### Unified Asset

| Field | Type | Source | Notes |
|-------|------|--------|-------|
| asset_id | UUID | Generated/CMDB | Primary key |
| fqdn | string | All | Canonical hostname |
| ip_address | string | All | Primary IP |
| business_unit | string | CMDB | Authoritative |
| owner_email | string | CMDB > Qualys | Fallback chain |
| os | string | Qualys | Operating system |
| created_at | datetime | CMDB | Asset creation |
| last_seen | datetime | MAX(all) | Most recent observation |
| is_active | bool | Derived | last_seen > now - 30d |
| age_days | int | Derived | now - created_at |
| criticality_score | float | Derived | See formula below |
| sources | list[str] | Tracking | Origin systems |
| data_quality_issues | list[str] | Tracking | Detected problems |

### Unified Vulnerability

| Field | Type | Source | Notes |
|-------|------|--------|-------|
| vuln_id | UUID | Generated | Primary key |
| asset_id | UUID | FK | Link to unified asset |
| cve | string | All | CVE identifier |
| severity | int (1-5) | Normalized | Unified scale |
| cvss | float | Tenable | CVSS score |
| vpr | float | Tenable | Vulnerability Priority Rating |
| first_seen | datetime | MIN(all) | Earliest detection |
| last_seen | datetime | MAX(all) | Latest observation |
| status | enum | Merged | open/resolved |
| resolved_at | datetime | Any | Resolution timestamp |
| confidence | float | Computed | Merge confidence 0-1 |
| sources | list[str] | Tracking | Origin scanners |
| source_ids | dict | Tracking | Original IDs per source |
| merge_reasoning | string | LLM | Explanation of merge decision |

## Merge & Confidence Rules

### Asset Matching

Primary key: **FQDN** (hostname)
Secondary validation: **IP address**

```python
match_confidence = 0.0
if asset_a.fqdn == asset_b.fqdn:
    match_confidence += 0.6
if asset_a.ip == asset_b.ip:
    match_confidence += 0.4
```

### Vulnerability Matching

Primary key: **(asset_fqdn, CVE)**

```python
match_confidence = 0.0
if vuln_a.cve == vuln_b.cve:
    match_confidence += 0.5
if vuln_a.asset_fqdn == vuln_b.asset_fqdn:
    match_confidence += 0.3
if vuln_a.asset_ip == vuln_b.asset_ip:
    match_confidence += 0.2
```

### Conflict Resolution Precedence

| Data Type | Field | Winner | Reasoning |
|-----------|-------|--------|-----------|
| Asset | business_unit | CMDB | Organizational source of truth |
| Asset | owner_email | CMDB > Qualys | CMDB is authoritative |
| Asset | os | Qualys | Technical scanner data |
| Asset | last_seen | MAX | Most recent wins |
| Vuln | severity | MAX | Conservative for security |
| Vuln | status | resolved if ANY resolved | Trust remediation |
| Vuln | first_seen | MIN | Earliest detection |
| Vuln | last_seen | MAX | Latest observation |

### Severity Normalization

| Source | Input | Unified (1-5) |
|--------|-------|---------------|
| Qualys | 1-5 | Direct mapping |
| Tenable CVSS | 9.0-10.0 | 5 (Critical) |
| Tenable CVSS | 7.0-8.9 | 4 (High) |
| Tenable CVSS | 4.0-6.9 | 3 (Medium) |
| Tenable CVSS | 0.1-3.9 | 2 (Low) |
| Tenable CVSS | 0 | 1 (Info) |

## Derived Field Formulas

### Asset Criticality Score (0-100)

```python
def compute_criticality(asset: Asset) -> float:
    score = 50.0  # Base score

    # Business unit importance
    bu_weights = {
        "FIN": 30,      # Financial systems are critical
        "PLATFORM": 25, # Shared infrastructure
        "ENG": 20,      # Engineering systems
        "HR": 15,       # HR systems (PII)
        "SALES": 10,    # Sales systems
    }
    score += bu_weights.get(asset.business_unit, 0)

    # Activity bonus
    if asset.is_active:
        score += 10

    # Age factor (older systems often have more dependencies)
    if asset.age_days > 365:
        score += 10
    elif asset.age_days > 180:
        score += 5

    return min(score, 100.0)
```

### Is Active

```python
is_active = (datetime.now() - last_seen).days <= 30
```

## Agent Tool Contracts

### FileReader
```yaml
name: FileReader
description: Reads CSV files and returns structured data
inputs:
  path: string (file path)
  format: string (csv, json)
outputs:
  data: list[dict]
  row_count: int
  columns: list[str]
```

### DBLoader
```yaml
name: DBLoader
description: Loads data from database tables
inputs:
  table: string
  query: string (optional)
outputs:
  data: list[dict]
  row_count: int
```

### Normalizer
```yaml
name: Normalizer
description: Transforms source data to unified schema
inputs:
  data: list[dict]
  source_type: string (qualys_asset, cmdb_asset, qualys_vuln, tenable_vuln)
  mapping_config: dict (optional, LLM-inferred if not provided)
outputs:
  normalized: list[UnifiedModel]
  mapping_used: dict
  issues: list[DataQualityIssue]
```

### Merger
```yaml
name: Merger
description: Merges records from multiple sources
inputs:
  records: list[list[UnifiedModel]]
  entity_type: string (asset, vulnerability)
outputs:
  merged: list[UnifiedModel]
  decisions: list[MergeDecision]
  confidence_scores: list[float]
```

### Scorer
```yaml
name: Scorer
description: Computes derived fields
inputs:
  records: list[UnifiedModel]
outputs:
  scored: list[UnifiedModel]
```

### Summarizer
```yaml
name: Summarizer
description: Generates Top N vulnerabilities per business unit
inputs:
  vulnerabilities: list[Vulnerability]
  assets: list[Asset]
  top_n: int (default 10)
outputs:
  summaries: dict[str, list[VulnSummary]]
```

### DQReporter
```yaml
name: DQReporter
description: Computes data quality metrics
inputs:
  assets: list[Asset]
  vulnerabilities: list[Vulnerability]
outputs:
  metrics: DataQualityMetrics
  issues: list[DataQualityIssue]
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/v1/summary | Top 10 vulns per all BUs |
| GET | /api/v1/summary/{bu} | Top 10 for specific BU |
| GET | /api/v1/assets | List all assets (paginated) |
| GET | /api/v1/assets/{id} | Asset with open vulns |
| GET | /api/v1/vulnerabilities | List vulns (paginated, filterable) |
| GET | /api/v1/alerts | BUs exceeding thresholds |
| GET | /api/v1/dq-metrics | Data quality dashboard |
| GET | /api/v1/traces/{run_id} | Pipeline run decisions |
| POST | /api/v1/run | Trigger pipeline execution |
| GET | /api/v1/health | Health check |

## Implementation Phases

### Phase 1: Foundation
- Project structure
- Pydantic models
- Database schema
- Seed data files

### Phase 2: Tools
- FileReader, DBLoader
- Normalizer with mapping configs
- Validator

### Phase 3: Agent Core
- Tool registry
- Planning loop
- Execution engine
- Trace logging

### Phase 4: Processing
- Merger with confidence scoring
- LLM reasoning integration
- Deduplication logic
- Derived field computation

### Phase 5: Serving
- FastAPI application
- All endpoints
- Summarizer
- DQ Reporter

### Phase 6: Quality
- Comprehensive test suite
- Docker configuration
- Documentation

## Testing Strategy

### Unit Tests
- Model validation
- Normalization transforms
- Merge logic
- Confidence calculations

### Integration Tests
- Full pipeline with seed data
- API endpoint responses
- Database persistence

### Data Tests
- Verify seed data produces expected outputs
- Edge cases (missing fields, conflicts)
- Idempotency (re-running produces same results)
