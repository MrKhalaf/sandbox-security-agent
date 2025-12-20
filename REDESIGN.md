# Security Agent Redesign: Hallucination-Free Architecture

## Problem with Current Design

The current implementation uses LLM in the **critical data path**:
- `generate_plan()` - LLM decides what steps to execute
- `explain_merge_decision()` - LLM generates explanations
- `infer_field_mapping()` - LLM guesses field mappings
- `generate_summary_narrative()` - LLM writes executive summaries

**This introduces hallucination risk.** An LLM could:
- Generate a plan that skips critical steps
- Explain a merge decision incorrectly
- Infer wrong field mappings for new sources
- Create summaries with fabricated statistics

## Cogent Security Principles Applied

### 1. Grounded in Your Data (RAG-Based)

**Before:** LLM generates content from its training data
**After:** All outputs derived from actual source data with citations

```python
# WRONG: LLM generates explanation
explanation = llm.generate("Explain why we chose CMDB owner...")

# RIGHT: Template with actual data citations
explanation = GroundedExplanation(
    decision="owner_email = alice@acme.com",
    sources={
        "cmdb": Citation(table="cmdb_assets", row_id="...", value="alice@acme.com"),
        "qualys": Citation(file="assets_qualys.csv", row=1, value="scanner@acme.com"),
    },
    rule="CMDB is authoritative for ownership (policy: config/policies.yaml:12)",
    confidence=0.95,  # Based on source agreement, not LLM
)
```

### 2. Context-Aware by Design

**Before:** LLM infers context from prompts
**After:** Explicit configuration with statistical baselines

```yaml
# Organization-specific context in config
org_context:
  remediation_slas:
    critical: 7 days
    high: 30 days
  ownership_schema: "email"
  business_unit_hierarchy:
    FIN: {parent: CORP, criticality: high}
    ENG: {parent: CORP, criticality: medium}

# When data is missing, use baselines not guessing
baseline_inference:
  missing_owner:
    strategy: "use_bu_default"  # Not LLM guessing
    confidence_penalty: 0.3
  missing_bu:
    strategy: "mark_unknown"
    alert: true
```

### 3. Guardrails That Stop Hallucinations

**Four-layer validation:**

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

## Architecture Changes

### Remove: LLM in Critical Path

| Component | Before | After |
|-----------|--------|-------|
| Planning | LLM generates plan | Deterministic planner from config |
| Merge explanation | LLM writes text | Template with source citations |
| Field mapping | LLM infers mappings | Explicit config or similarity matching |
| Summary narrative | LLM generates prose | Template with actual numbers |

### Add: Provenance System

```python
@dataclass
class Provenance:
    """Complete lineage for any data value."""
    source_type: str          # "csv", "database", "derived"
    source_name: str          # "assets_qualys.csv", "cmdb_assets"
    source_id: str            # Row ID, primary key
    field_name: str           # Original field name
    original_value: Any       # Value before transformation
    transformed_value: Any    # Value after transformation
    transformation: str       # "direct", "normalized", "merged"
    timestamp: datetime       # When this was recorded

    def cite(self) -> str:
        """Generate human-readable citation."""
        return f"{self.source_name}:{self.source_id}.{self.field_name}"
```

Every field in the unified model carries provenance:

```python
class Asset(BaseModel):
    fqdn: str
    fqdn_provenance: Provenance  # Where did this value come from?

    business_unit: str | None
    business_unit_provenance: Provenance | None
```

### Add: Grounded Explanation Templates

Instead of LLM-generated text, use templates that cite actual data:

```python
MERGE_TEMPLATES = {
    "precedence": """
Field '{field}' was set to '{chosen_value}' from {chosen_source}.

Source values:
{source_citations}

Rule applied: {rule_name}
Policy reference: {policy_ref}
Confidence: {confidence:.0%}

This decision is deterministic and will produce the same result on re-run.
""",
    "conflict_max": """
Field '{field}' had conflicting values across sources.
Chose maximum value '{chosen_value}' for security (conservative approach).

Source values:
{source_citations}

Confidence: {confidence:.0%} (based on source agreement)
""",
}
```

### Add: Statistical Baseline Inference

When data is missing, compute confidence from data distribution:

```python
class BaselineInference:
    """Infer missing values from data patterns, not LLM."""

    def infer_business_unit(self, asset: Asset) -> tuple[str | None, float]:
        """
        Infer BU from hostname patterns in existing data.
        Returns (inferred_value, confidence).
        """
        if not asset.fqdn:
            return None, 0.0

        # Look at hostname prefixes in known data
        prefix = asset.fqdn.split("-")[0] if "-" in asset.fqdn else asset.fqdn

        # Count BU distribution for this prefix
        matches = self._get_assets_with_prefix(prefix)
        if not matches:
            return None, 0.0

        bu_counts = Counter(a.business_unit for a in matches if a.business_unit)
        if not bu_counts:
            return None, 0.0

        most_common_bu, count = bu_counts.most_common(1)[0]
        confidence = count / len(matches)  # Based on data, not LLM

        return most_common_bu, confidence
```

### Add: Source Validation

```python
class SourceValidator:
    """Validate facts against authoritative sources."""

    async def validate_cve(self, cve: str) -> ValidationResult:
        """Verify CVE exists in known databases."""
        # Check against cached NVD data or vendor feeds
        if cve in self.known_cves:
            return ValidationResult(valid=True, source="nvd_cache")

        # Don't make up CVE info - mark as unverified
        return ValidationResult(
            valid=False,
            source=None,
            message=f"CVE {cve} not found in verified sources"
        )

    async def validate_asset_exists(self, fqdn: str) -> ValidationResult:
        """Verify asset exists in CMDB."""
        if fqdn in self.cmdb_assets:
            return ValidationResult(valid=True, source="cmdb")

        return ValidationResult(
            valid=False,
            source=None,
            message=f"Asset {fqdn} not in CMDB - may be shadow IT"
        )
```

### Add: Output Review Gate

```python
class OutputValidator:
    """Ensure all outputs can be traced to source."""

    def validate_summary(self, summary: BusinessUnitSummary) -> ValidationResult:
        """Verify summary contains only grounded facts."""
        issues = []

        # Every number must trace to source data
        if not self._can_verify_count(summary.total_open_vulns):
            issues.append("total_open_vulns cannot be verified")

        # Every top vulnerability must exist in our data
        for vuln in summary.top_vulnerabilities:
            if not self._vuln_exists(vuln.vuln_id):
                issues.append(f"Vulnerability {vuln.vuln_id} not in source data")

        if issues:
            return ValidationResult(
                valid=False,
                issues=issues,
                action="reject"  # Don't serve unverifiable data
            )

        return ValidationResult(valid=True)
```

## New Pipeline Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                    HALLUCINATION-FREE PIPELINE                   │
└─────────────────────────────────────────────────────────────────┘

1. INGEST with Sanitization
   ├── Load CSV/DB sources
   ├── Validate against expected schemas
   ├── Reject malformed records (log for review)
   └── Tag each record with provenance

2. NORMALIZE with Explicit Mappings
   ├── Apply configured field mappings (no LLM inference)
   ├── Transform values with documented rules
   ├── Track provenance through transformation
   └── Flag unmapped fields for manual review

3. VALIDATE Sources
   ├── Cross-check CVEs against known databases
   ├── Verify assets exist in CMDB
   ├── Flag discrepancies as data quality issues
   └── Mark unverifiable data with low confidence

4. MERGE with Deterministic Rules
   ├── Apply precedence rules from config
   ├── Compute confidence from source agreement
   ├── Generate grounded explanations (templates + citations)
   └── Track all merge decisions with provenance

5. DERIVE with Documented Formulas
   ├── Compute fields using explicit formulas
   ├── Store formula + inputs in provenance
   ├── Use statistical baselines for missing data
   └── Apply confidence penalties for inferred values

6. VALIDATE Outputs
   ├── Every field must have provenance
   ├── Every summary stat must be verifiable
   ├── Reject outputs that can't be traced
   └── "If we can't cite it, we don't serve it"

7. SERVE with Transparency
   ├── Include provenance in API responses (optional)
   ├── Provide inspection endpoint for any decision
   ├── Show confidence scores with methodology
   └── Link to policy references for rules
```

## API Changes

### Add: Provenance Inspection Endpoint

```http
GET /api/v1/provenance/{entity_type}/{entity_id}/{field}

Response:
{
  "entity_type": "asset",
  "entity_id": "11111111-1111-1111-1111-111111111111",
  "field": "owner_email",
  "current_value": "alice@acme.com",
  "provenance": {
    "source": "cmdb_assets",
    "source_id": "11111111-1111-1111-1111-111111111111",
    "original_field": "owner_email",
    "original_value": "alice@acme.com",
    "transformation": "direct",
    "confidence": 1.0
  },
  "competing_values": [
    {
      "source": "assets_qualys.csv",
      "row": 1,
      "value": "alice@acme.com",
      "reason_not_chosen": "CMDB takes precedence (policy: merge_rules.assets.owner_email)"
    }
  ]
}
```

### Add: Decision Explanation Endpoint

```http
GET /api/v1/explain/{decision_id}

Response:
{
  "decision_id": "merge-vuln-12345",
  "decision_type": "vulnerability_merge",
  "entities_merged": ["Q-V-1001", "19506"],
  "result": {
    "cve": "CVE-2024-12345",
    "severity": 5,
    "status": "open"
  },
  "explanation": {
    "severity": {
      "rule": "Take maximum severity (conservative)",
      "sources": {
        "qualys": {"value": 4, "citation": "vulns_qualys.csv:1"},
        "tenable": {"value": 5, "citation": "vulns_tenable.csv:1"}
      },
      "chosen": 5,
      "confidence": 0.9
    }
  },
  "policy_references": [
    "config/agent_manifest.yaml:merge_rules.vulnerabilities.severity"
  ],
  "deterministic": true,
  "reproducible": true
}
```

## What Gets Removed

1. **LLM plan generation** - Replaced with deterministic config-driven planner
2. **LLM merge explanations** - Replaced with template + citation system
3. **LLM field inference** - Replaced with explicit config or similarity matching
4. **LLM narrative generation** - Replaced with templates + actual numbers

## What LLM CAN Be Used For (Optional, Non-Critical)

If LLM integration is desired, it should be:
- **Post-hoc only**: Generate prose AFTER deterministic decisions are made
- **Non-blocking**: Failure doesn't affect data processing
- **Clearly labeled**: "AI-generated summary" vs "Verified data"
- **Grounded**: Must cite actual data, can't invent facts

Example safe LLM use:
```python
# LLM can SUMMARIZE verified data, but can't DECIDE anything
narrative = llm.summarize(
    template="Summarize these verified facts: {facts}",
    facts=verified_metrics,  # Only grounded data
    constraints=["Don't add information not in the facts"],
)
# Clearly label as AI-generated
response.ai_narrative = narrative
response.ai_narrative_disclaimer = "AI-generated summary of verified data"
```

## Implementation Priority

1. **Phase 1: Add Provenance** (Critical)
   - Every field tracks its source
   - Every decision citable

2. **Phase 2: Replace LLM Planner** (Critical)
   - Deterministic execution from config
   - No LLM in planning path

3. **Phase 3: Add Guardrails** (Critical)
   - Input validation
   - Output validation
   - Source cross-checking

4. **Phase 4: Template Explanations** (Important)
   - Replace LLM explanations
   - Use templates with citations

5. **Phase 5: Statistical Baselines** (Important)
   - Infer from data patterns
   - No LLM guessing

6. **Phase 6: Inspection APIs** (Nice-to-have)
   - Provenance endpoint
   - Decision explanation endpoint
