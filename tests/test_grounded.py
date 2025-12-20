"""
Tests for grounded execution components.

These tests verify that the hallucination-free components:
- DeterministicPlanner: produces identical plans every time
- ExplanationTemplates: generates grounded, citable explanations
- BaselineInference: infers missing values from data patterns
- GroundedSummaryGenerator: creates summaries from verified data
"""

from datetime import datetime

import pytest

from agent.grounded import (
    DeterministicPlanner,
    PipelineStep,
    ExplanationTemplates,
    BaselineInference,
    GroundedSummaryGenerator,
)
from agent.provenance import ProvenanceTracker


class TestDeterministicPlanner:
    """Tests for the deterministic config-driven planner."""

    @pytest.fixture
    def planner(self):
        return DeterministicPlanner()

    def test_planner_returns_plan(self, planner):
        """Test that planner returns a valid plan."""
        plan = planner.get_plan()

        assert plan is not None
        assert len(plan) > 0
        assert all(isinstance(step, PipelineStep) for step in plan)

    def test_plan_is_deterministic(self, planner):
        """Test that the same planner produces identical plans."""
        plan1 = planner.get_plan()
        plan2 = planner.get_plan()

        assert len(plan1) == len(plan2)

        for step1, step2 in zip(plan1, plan2):
            assert step1.step == step2.step
            assert step1.name == step2.name
            assert step1.tool == step2.tool
            assert step1.description == step2.description

    def test_plan_steps_have_dependencies(self, planner):
        """Test that plan steps have proper dependencies defined."""
        plan = planner.get_plan()

        # Later steps should depend on earlier ones
        step_numbers = {step.step for step in plan}

        for step in plan:
            for dep in step.depends_on:
                assert dep in step_numbers
                assert dep < step.step  # Dependencies must be earlier

    def test_plan_steps_have_policy_refs(self, planner):
        """Test that most steps reference policies."""
        plan = planner.get_plan()

        steps_with_policy = [s for s in plan if s.policy_ref]

        # Most steps should have policy references
        assert len(steps_with_policy) > len(plan) // 2

    def test_canonical_pipeline_includes_key_stages(self, planner):
        """Test that canonical pipeline includes required stages."""
        plan = planner.get_plan()
        step_names = [s.name for s in plan]

        # Should include data loading
        assert any("load" in name.lower() or "qualys" in name.lower() for name in step_names)

        # Should include normalization
        assert any("normalize" in name.lower() for name in step_names)

        # Should include merge
        assert any("merge" in name.lower() for name in step_names)

        # Should include validation
        assert any("validate" in name.lower() for name in step_names)

    def test_plan_explanation_is_grounded(self, planner):
        """Test that plan explanation cites configuration."""
        explanation = planner.explain_plan()

        assert "deterministic" in explanation.lower()
        assert "configuration" in explanation.lower() or "config" in explanation.lower()

    def test_different_planners_produce_same_plan(self):
        """Test that different planner instances produce identical plans."""
        planner1 = DeterministicPlanner()
        planner2 = DeterministicPlanner()

        plan1 = planner1.get_plan()
        plan2 = planner2.get_plan()

        assert len(plan1) == len(plan2)
        for s1, s2 in zip(plan1, plan2):
            assert s1.name == s2.name
            assert s1.tool == s2.tool


class TestPipelineStep:
    """Tests for PipelineStep model."""

    def test_step_creation(self):
        """Test creating a pipeline step."""
        step = PipelineStep(
            step=1,
            name="load_assets",
            tool="file_reader",
            description="Load asset data from CSV",
            inputs={"path": "data/assets.csv"},
            depends_on=[],
            policy_ref="config/manifest.yaml:data_sources.assets",
        )

        assert step.step == 1
        assert step.name == "load_assets"
        assert step.tool == "file_reader"
        assert "path" in step.inputs

    def test_step_with_dependencies(self):
        """Test creating step with dependencies."""
        step = PipelineStep(
            step=5,
            name="merge_assets",
            tool="merger",
            description="Merge assets from multiple sources",
            depends_on=[1, 2, 3, 4],
        )

        assert len(step.depends_on) == 4
        assert all(dep < step.step for dep in step.depends_on)


class TestExplanationTemplates:
    """Tests for template-based explanations."""

    def test_format_merge_precedence(self):
        """Test formatting a precedence-based merge explanation."""
        explanation = ExplanationTemplates.format_merge_precedence(
            field="owner_email",
            value="alice@acme.com",
            source="cmdb",
            source_values={
                "cmdb": "alice@acme.com",
                "qualys": "scanner@acme.com",
            },
            rule="CMDB is authoritative for ownership",
            policy_ref="config/agent_manifest.yaml:merge_rules.assets.owner_email",
            confidence=0.95,
        )

        # Should include all required elements
        assert "owner_email" in explanation
        assert "alice@acme.com" in explanation
        assert "cmdb" in explanation.lower()
        assert "qualys" in explanation.lower()
        assert "95%" in explanation or "0.95" in explanation
        assert "CHOSEN" in explanation

    def test_format_merge_max(self):
        """Test formatting a max-value merge explanation."""
        explanation = ExplanationTemplates.format_merge_max(
            field="severity",
            value=5,
            source_values={
                "qualys": 4,
                "tenable": 5,
            },
            policy_ref="config/agent_manifest.yaml:merge_rules.vulnerabilities.severity",
            confidence=0.9,
        )

        assert "severity" in explanation
        assert "5" in explanation
        assert "maximum" in explanation.lower()
        assert "CHOSEN" in explanation

    def test_format_derived(self):
        """Test formatting a derived field explanation."""
        explanation = ExplanationTemplates.format_derived(
            field="criticality_score",
            value=85,
            formula="(severity * 10) + (age_days / 2) + base_score",
            inputs={
                "severity": 5,
                "age_days": 30,
                "base_score": 20,
            },
            policy_ref="config/agent_manifest.yaml:derived_fields.criticality_score",
        )

        assert "criticality_score" in explanation
        assert "85" in explanation
        assert "severity" in explanation
        assert "formula" in explanation.lower()

    def test_explanations_are_deterministic(self):
        """Test that same inputs produce identical explanations."""
        def generate():
            return ExplanationTemplates.format_merge_precedence(
                field="business_unit",
                value="ENG",
                source="cmdb",
                source_values={"cmdb": "ENG", "qualys": "Engineering"},
                rule="CMDB authoritative",
                policy_ref="policy:1",
                confidence=1.0,
            )

        exp1 = generate()
        exp2 = generate()

        assert exp1 == exp2

    def test_explanations_include_confidence(self):
        """Test that all explanations include confidence scores."""
        explanation = ExplanationTemplates.format_merge_max(
            field="cvss",
            value=9.8,
            source_values={"source1": 9.8, "source2": 7.5},
            policy_ref="policy:severity",
            confidence=0.85,
        )

        assert "85%" in explanation or "0.85" in explanation


class TestBaselineInference:
    """Tests for statistical baseline inference."""

    @pytest.fixture
    def inference(self):
        inf = BaselineInference()
        # Learn patterns from sample data
        sample_assets = [
            {"fqdn": "web-01.acme.local", "business_unit": "ENG"},
            {"fqdn": "web-02.acme.local", "business_unit": "ENG"},
            {"fqdn": "web-03.acme.local", "business_unit": "ENG"},
            {"fqdn": "db-01.acme.local", "business_unit": "ENG"},
            {"fqdn": "db-02.acme.local", "business_unit": "ENG"},
            {"fqdn": "fin-01.acme.local", "business_unit": "FIN"},
            {"fqdn": "fin-02.acme.local", "business_unit": "FIN"},
            {"fqdn": "hr-app.acme.local", "business_unit": "HR"},
        ]
        inf.learn_patterns(sample_assets)
        return inf

    @pytest.fixture
    def tracker(self):
        return ProvenanceTracker()

    def test_learn_patterns(self, inference):
        """Test that patterns are learned from asset data."""
        # After learning, should have prefix patterns
        assert len(inference._bu_by_prefix) > 0
        assert "web" in inference._bu_by_prefix
        assert "db" in inference._bu_by_prefix

    def test_infer_business_unit_strong_pattern(self, inference, tracker):
        """Test inference with strong pattern match."""
        # "web-" prefix strongly associated with ENG
        inferred_bu, provenance = inference.infer_business_unit(
            "web-04.acme.local", tracker
        )

        assert inferred_bu == "ENG"
        assert provenance.confidence > 0.5
        assert provenance.confidence <= 0.85  # Capped for inferences

    def test_infer_business_unit_no_pattern(self, inference, tracker):
        """Test inference with no matching pattern."""
        # "unknown-" prefix has no pattern
        inferred_bu, provenance = inference.infer_business_unit(
            "unknown-server.acme.local", tracker
        )

        assert inferred_bu is None
        assert provenance.confidence == 0.0

    def test_infer_business_unit_returns_provenance(self, inference, tracker):
        """Test that inference returns proper provenance."""
        inferred_bu, provenance = inference.infer_business_unit(
            "web-05.acme.local", tracker
        )

        assert provenance is not None
        assert provenance.current_value == inferred_bu
        assert "infer" in str(provenance.transformation).lower()

    def test_infer_severity_from_cvss(self, inference, tracker):
        """Test CVSS to severity conversion."""
        test_cases = [
            (9.8, 5),   # Critical
            (9.0, 5),   # Critical threshold
            (8.5, 4),   # High
            (7.0, 4),   # High threshold
            (6.5, 3),   # Medium
            (4.0, 3),   # Medium threshold
            (3.5, 2),   # Low
            (0.1, 2),   # Low
            (0.0, 1),   # Info
        ]

        for cvss, expected_severity in test_cases:
            severity, provenance = inference.infer_severity_from_cvss(cvss, tracker)
            assert severity == expected_severity, f"CVSS {cvss} should map to severity {expected_severity}"

    def test_severity_inference_is_deterministic(self, inference, tracker):
        """Test that CVSS conversion is deterministic."""
        sev1, _ = inference.infer_severity_from_cvss(9.5, tracker)
        sev2, _ = inference.infer_severity_from_cvss(9.5, tracker)

        assert sev1 == sev2

    def test_severity_has_full_confidence(self, inference, tracker):
        """Test that deterministic conversion has 100% confidence."""
        _, provenance = inference.infer_severity_from_cvss(9.8, tracker)

        assert provenance.confidence == 1.0  # Deterministic formula

    def test_inference_confidence_capped(self, inference, tracker):
        """Test that inferred values have capped confidence."""
        # Even with perfect pattern match, inference confidence is limited
        inferred_bu, provenance = inference.infer_business_unit(
            "web-10.acme.local", tracker
        )

        # Should be capped at 85%
        assert provenance.confidence <= 0.85


class TestGroundedSummaryGenerator:
    """Tests for template-based summary generation."""

    @pytest.fixture
    def generator(self):
        return GroundedSummaryGenerator()

    def test_generate_summary(self, generator):
        """Test generating an executive summary."""
        metrics = {
            "total_assets": 100,
            "active_assets": 95,
            "total_vulnerabilities": 250,
            "open_vulnerabilities": 180,
            "critical_open": 15,
            "high_open": 45,
            "pct_assets_missing_owner": 5.0,
            "pct_high_confidence": 92.0,
        }

        bu_summaries = {
            "ENG": {"total_open_vulns": 80, "critical_count": 8, "high_count": 20},
            "FIN": {"total_open_vulns": 50, "critical_count": 5, "high_count": 15},
            "HR": {"total_open_vulns": 50, "critical_count": 2, "high_count": 10},
        }

        summary = generator.generate_summary(metrics, bu_summaries)

        # Should include all key metrics
        assert "100" in summary  # total_assets
        assert "95" in summary   # active_assets
        assert "250" in summary  # total_vulnerabilities
        assert "180" in summary  # open_vulnerabilities
        assert "15" in summary   # critical
        assert "45" in summary   # high

        # Should include BU breakdown
        assert "ENG" in summary
        assert "FIN" in summary
        assert "HR" in summary

    def test_summary_includes_timestamp(self, generator):
        """Test that summary includes generation timestamp."""
        summary = generator.generate_summary({}, {})
        assert "Generated:" in summary

    def test_summary_includes_provenance_notice(self, generator):
        """Test that summary mentions provenance endpoint."""
        summary = generator.generate_summary({}, {})
        assert "provenance" in summary.lower()

    def test_summary_is_deterministic(self, generator):
        """Test that same inputs produce same summary (except timestamp)."""
        metrics = {"total_assets": 50, "active_assets": 45}
        bu_summaries = {"ENG": {"total_open_vulns": 10, "critical_count": 1, "high_count": 3}}

        summary1 = generator.generate_summary(metrics, bu_summaries)
        summary2 = generator.generate_summary(metrics, bu_summaries)

        # Remove timestamps for comparison
        lines1 = [l for l in summary1.split("\n") if "Generated:" not in l]
        lines2 = [l for l in summary2.split("\n") if "Generated:" not in l]

        assert lines1 == lines2

    def test_summary_handles_empty_bu(self, generator):
        """Test summary generation with no business units."""
        summary = generator.generate_summary(
            {"total_assets": 0, "total_vulnerabilities": 0},
            {}
        )

        assert "0" in summary
        assert "Business Unit Breakdown:" in summary


class TestGroundedExecutionIntegration:
    """Integration tests for grounded execution components."""

    def test_planner_to_execution_flow(self):
        """Test that planner output drives deterministic execution."""
        planner = DeterministicPlanner()
        plan = planner.get_plan()

        # Each step should be executable
        for step in plan:
            assert step.tool in [
                "file_reader", "db_loader", "normalizer", "merger",
                "scorer", "summarizer", "dq_reporter", "guardrails",
                "source_validator", "output_validator", "baseline_inference"
            ]

    def test_inference_to_explanation_flow(self):
        """Test that inferences produce proper explanations."""
        tracker = ProvenanceTracker()
        inference = BaselineInference()

        # Learn patterns
        inference.learn_patterns([
            {"fqdn": "srv-01.acme.local", "business_unit": "OPS"},
            {"fqdn": "srv-02.acme.local", "business_unit": "OPS"},
        ])

        # Infer
        inferred_bu, provenance = inference.infer_business_unit(
            "srv-03.acme.local", tracker
        )

        # Provenance should be explainable
        assert provenance is not None
        assert provenance.transformation_details is not None or \
               "infer" in str(provenance.transformation).lower()
