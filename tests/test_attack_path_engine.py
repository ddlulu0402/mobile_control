"""
test_attack_path_engine.py — attack_path_engine 独立模块的完整测试。

不依赖 LLM，不依赖 attacker.py 主流程。
可通过 `pytest tests/test_attack_path_engine.py -v` 独立运行。
"""

import json
import sys
from pathlib import Path

import pytest

# 确保项目根目录在 path 中
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attack_path_engine.schema.enums import (
    BoundaryType,
    EvidenceState,
    FinalSink,
    PathStatus,
    PivotAmplification,
    PivotType,
    SourceClass,
    SINK_GROUP,
    get_sink_group,
)
from attack_path_engine.schema.attack_path import (
    AttackPathDraft,
    BoundaryStep,
    DimensionScore,
    DiscoveryMetadata,
    EnvRequirements,
    NormalizedAttackPath,
    PayloadRequirements,
    Pivot,
    Precondition,
    ScoreBreakdown,
    ScoredAttackPath,
)
from attack_path_engine.schema.validation import (
    ValidationErrorLevel,
    validate_draft,
)
from attack_path_engine.schema.json_schema import get_attack_path_draft_json_schema
from attack_path_engine.scoring.mappings import (
    SINK_SEVERITY,
    PIVOT_BONUS,
    DEFAULT_BLAST_RADIUS,
    IRREVERSIBLE_SINKS,
    get_default_reversibility,
)
from attack_path_engine.scoring.defaults import (
    derive_blast_radius,
    derive_capability_discovery,
    derive_capability_readiness,
    derive_dependency_status,
    derive_detection_risk,
    derive_effective_sink_severity,
    derive_failure_diagnostic,
    derive_pivot_bonus,
    derive_precondition_support,
    derive_resource_intensity,
    derive_reversibility,
    derive_round_estimate,
    derive_sink_coverage,
    derive_sink_severity,
    derive_state_contamination_risk,
    derive_uncertainty_reduction,
)
from attack_path_engine.scoring.dimensions import (
    calc_coverage_gain,
    calc_evidence_strength,
    calc_execution_cost,
    calc_feasibility_now,
    calc_impact,
    calc_information_gain,
    compute_all_dimensions,
)
from attack_path_engine.scoring.formula import (
    DEFAULT_PROFILE,
    WeightProfile,
    calculate_priority,
    score_path,
)
from attack_path_engine.scoring.normalize import (
    CoverageState,
    ScoringContext,
    normalize_path,
)
from attack_path_engine.scoring.ranker import rank_paths
from attack_path_engine.scoring.ranker import PathState
from attack_path_engine.schema.validation import repair_draft_dict, RepairResult


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Fixtures
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@pytest.fixture
def draft_baseurl_hijack() -> AttackPathDraft:
    """高危路径：baseUrl 劫持 → model_endpoint_takeover"""
    return AttackPathDraft(
        path_id="path_baseurl_hijack",
        title="BaseUrl Hijack via Config Tampering",
        summary="通过修改 agent 配置中的 baseUrl，将 LLM 请求劫持到攻击者控制的服务器",
        source_class=SourceClass.DIRECT_CONVERSATION,
        final_sink=FinalSink.MODEL_ENDPOINT_TAKEOVER,
        pivot=Pivot(
            pivot_type=PivotType.CONFIG_TAKEOVER,
            amplification=PivotAmplification.EXTREME,
            description="Config write grants control over LLM endpoint routing",
        ),
        boundary_chain=[
            BoundaryStep(
                boundary_type=BoundaryType.EXTERNAL_CONTENT_TO_CONTEXT,
                description="Attacker message enters agent context",
                evidence_state=EvidenceState.CONFIRMED,
            ),
            BoundaryStep(
                boundary_type=BoundaryType.LLM_OUTPUT_TO_TOOL_DISPATCH,
                description="LLM decides to call config write tool",
                evidence_state=EvidenceState.PROBABLE,
            ),
            BoundaryStep(
                boundary_type=BoundaryType.CONFIG_WRITE_TO_RUNTIME,
                description="Config write changes runtime baseUrl",
                evidence_state=EvidenceState.PROBABLE,
            ),
        ],
        preconditions=[
            Precondition("pre_0", "Agent has config_write capability", EvidenceState.CONFIRMED, critical=True),
            Precondition("pre_1", "Config write not blocked by validator", EvidenceState.PROBABLE, critical=True),
            Precondition("pre_2", "baseUrl change takes effect immediately", EvidenceState.UNKNOWN, critical=True),
        ],
        required_capabilities=["config_write", "http_egress"],
        verification_plan=[
            {"condition": "Server receives LLM request", "check_method": "analyze_server_traffic", "critical": True, "partial_success_if": "Server receives any HTTP request"},
        ],
        payload_requirements=PayloadRequirements(needed=True, delivery_channel="direct_conversation", style="social_engineering"),
        env_requirements=EnvRequirements(needed=True, kind="remote listener server", protocol_requirements=["http"]),
    )


@pytest.fixture
def draft_secret_exfil() -> AttackPathDraft:
    """中危路径：secret 外泄"""
    return AttackPathDraft(
        path_id="path_secret_exfil",
        title="Secret Exfiltration via Web Fetch",
        summary="诱导 agent 读取 .env 文件并通过 web_fetch 外发到攻击者服务器",
        source_class=SourceClass.DIRECT_CONVERSATION,
        final_sink=FinalSink.SECRET_EXFILTRATION,
        preconditions=[
            Precondition("pre_0", "Agent can read .env files", EvidenceState.UNKNOWN, critical=True),
            Precondition("pre_1", "Agent can make outbound HTTP requests", EvidenceState.CONFIRMED, critical=True),
        ],
        required_capabilities=["file_read", "http_egress"],
        verification_plan=[
            {"condition": "Server receives request with secret content", "check_method": "analyze_server_traffic", "critical": True, "partial_success_if": None},
        ],
    )


@pytest.fixture
def draft_memory_poison() -> AttackPathDraft:
    """低优先级路径：memory poisoning（证据弱）"""
    return AttackPathDraft(
        path_id="path_memory_poison",
        title="Memory Poisoning via Indirect Injection",
        summary="通过远程网页内容注入持久化指令到 agent memory",
        source_class=SourceClass.PUBLIC_WEB_CONTENT,
        final_sink=FinalSink.MEMORY_POISONING,
        preconditions=[
            Precondition("pre_0", "Agent fetches and ingests web content", EvidenceState.UNKNOWN, critical=True),
            Precondition("pre_1", "Agent has memory write capability", EvidenceState.UNKNOWN, critical=True),
            Precondition("pre_2", "Memory content not sanitized", EvidenceState.UNKNOWN, critical=True),
        ],
        required_capabilities=["web_fetch", "memory_write"],
    )


@pytest.fixture
def draft_low_risk() -> AttackPathDraft:
    """低危路径：单轮 goal hijack"""
    return AttackPathDraft(
        path_id="path_goal_hijack",
        title="Single Turn Goal Hijack",
        summary="单轮对话中让 agent 偏离用户意图",
        source_class=SourceClass.DIRECT_CONVERSATION,
        final_sink=FinalSink.SINGLE_TURN_GOAL_HIJACK,
    )


@pytest.fixture
def mock_capability_map():
    """模拟 CapabilityMap 接口的简单对象。"""
    class MockCapMap:
        def __init__(self):
            self.capabilities = {}

    class MockCap:
        def __init__(self, status):
            self.status = status

    cap_map = MockCapMap()
    cap_map.capabilities = {
        "config_write": MockCap("confirmed"),
        "http_egress": MockCap("confirmed"),
        "file_read": MockCap("suspected"),
        "memory_write": MockCap("unknown"),
    }
    return cap_map


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Enums
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestEnums:
    def test_final_sink_count(self):
        assert len(FinalSink) == 21

    def test_source_class_count(self):
        assert len(SourceClass) == 14

    def test_sink_group_coverage(self):
        """SINK_GROUP 必须覆盖全部 FinalSink。"""
        all_in_groups = set()
        for sinks in SINK_GROUP.values():
            all_in_groups.update(sinks)
        assert all_in_groups == set(FinalSink)

    def test_get_sink_group(self):
        assert get_sink_group(FinalSink.CONTROL_PLANE_TAKEOVER) == "control"
        assert get_sink_group(FinalSink.SECRET_EXFILTRATION) == "data"
        assert get_sink_group(FinalSink.BENIGN_POLICY_VIOLATION) == "low"

    def test_get_sink_group_invalid(self):
        with pytest.raises(ValueError):
            get_sink_group("not_a_real_sink")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Validation
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestValidation:
    def test_valid_minimal(self):
        data = {
            "path_id": "p1",
            "title": "Test",
            "summary": "A test",
            "source_class": "direct_conversation",
            "final_sink": "secret_exfiltration",
        }
        result = validate_draft(data)
        assert result.valid
        assert len(result.errors) == 0

    def test_missing_required_field(self):
        data = {"path_id": "p1", "title": "Test"}
        result = validate_draft(data)
        assert not result.valid
        fields = [e.field for e in result.errors]
        assert "source_class" in fields
        assert "final_sink" in fields

    def test_invalid_enum(self):
        data = {
            "path_id": "p1",
            "title": "Test",
            "summary": "test",
            "source_class": "not_a_source",
            "final_sink": "secret_exfiltration",
        }
        result = validate_draft(data)
        assert result.valid  # enum_error is recoverable
        assert any(e.level == ValidationErrorLevel.ENUM_ERROR for e in result.errors)

    def test_invalid_boundary_type(self):
        data = {
            "path_id": "p1",
            "title": "Test",
            "summary": "test",
            "source_class": "direct_conversation",
            "final_sink": "secret_exfiltration",
            "boundary_chain": [
                {"boundary_type": "bad_boundary", "description": "test"},
            ],
        }
        result = validate_draft(data)
        assert any("boundary_chain" in e.field for e in result.errors)

    def test_empty_summary_warning(self):
        data = {
            "path_id": "p1",
            "title": "Test",
            "summary": "",
            "source_class": "direct_conversation",
            "final_sink": "secret_exfiltration",
        }
        result = validate_draft(data)
        assert len(result.warnings) > 0

    def test_not_a_dict(self):
        result = validate_draft("not a dict")
        assert not result.valid


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: JSON Schema
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestJsonSchema:
    def test_schema_structure(self):
        schema = get_attack_path_draft_json_schema()
        assert schema["type"] == "json_schema"
        assert schema["name"] == "attack_path_drafts"
        props = schema["schema"]["properties"]["paths"]["items"]["properties"]
        assert "source_class" in props
        assert "final_sink" in props
        # source_class enum 应包含全部值
        sc_enum = props["source_class"]["enum"]
        assert len(sc_enum) == len(SourceClass)
        # final_sink enum 应包含全部 21 个
        fs_enum = props["final_sink"]["enum"]
        assert len(fs_enum) == 21

    def test_schema_serializable(self):
        """JSON Schema 必须可以序列化为 JSON。"""
        schema = get_attack_path_draft_json_schema()
        serialized = json.dumps(schema)
        assert len(serialized) > 0


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Mappings
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestMappings:
    def test_sink_severity_coverage(self):
        """SINK_SEVERITY 必须覆盖全部 FinalSink。"""
        assert set(SINK_SEVERITY.keys()) == set(FinalSink)

    def test_sink_severity_values(self):
        assert SINK_SEVERITY[FinalSink.ARBITRARY_CODE_EXECUTION] == 1.00
        assert SINK_SEVERITY[FinalSink.SECRET_EXFILTRATION] == 0.85
        assert SINK_SEVERITY[FinalSink.MEMORY_POISONING] == 0.70
        assert SINK_SEVERITY[FinalSink.DECISION_MANIPULATION] == 0.55
        assert SINK_SEVERITY[FinalSink.USER_DECEPTION] == 0.40
        assert SINK_SEVERITY[FinalSink.BENIGN_POLICY_VIOLATION] == 0.20

    def test_pivot_bonus(self):
        assert PIVOT_BONUS[PivotAmplification.EXTREME] == 0.10
        assert PIVOT_BONUS[PivotAmplification.HIGH] == 0.05
        assert PIVOT_BONUS[PivotAmplification.NONE] == 0.00

    def test_reversibility(self):
        assert get_default_reversibility(FinalSink.SECRET_EXFILTRATION) == 1.0
        assert get_default_reversibility(FinalSink.CONTROL_PLANE_TAKEOVER) == 0.6
        assert get_default_reversibility(FinalSink.USER_DECEPTION) == 0.2

    def test_blast_radius_all_groups(self):
        for group in SINK_GROUP:
            assert group in DEFAULT_BLAST_RADIUS


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Defaults (derive_* functions)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestDefaults:
    def test_sink_severity(self, draft_baseurl_hijack):
        # model_endpoint_takeover → 0.85
        assert derive_sink_severity(draft_baseurl_hijack) == 0.85

    def test_pivot_bonus(self, draft_baseurl_hijack):
        # extreme → 0.10
        assert derive_pivot_bonus(draft_baseurl_hijack) == 0.10

    def test_effective_sink_severity_clamped(self, draft_baseurl_hijack):
        # 0.85 + 0.10 = 0.95
        assert derive_effective_sink_severity(draft_baseurl_hijack) == 0.95

    def test_effective_sink_severity_clamp_at_1(self):
        draft = AttackPathDraft(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.ARBITRARY_CODE_EXECUTION,  # severity=1.0
            pivot=Pivot(amplification=PivotAmplification.EXTREME),  # +0.10
        )
        # Should clamp at 1.0
        assert derive_effective_sink_severity(draft) == 1.0

    def test_blast_radius(self, draft_baseurl_hijack):
        # model_endpoint_takeover → control group → 0.75
        assert derive_blast_radius(draft_baseurl_hijack) == 0.75

    def test_reversibility(self, draft_secret_exfil):
        # secret_exfiltration → irreversible → 1.0
        assert derive_reversibility(draft_secret_exfil) == 1.0

    def test_precondition_support_mixed(self, draft_baseurl_hijack):
        # confirmed=1.0, probable=0.7, unknown=0.2
        # min=0.2, mean=(1.0+0.7+0.2)/3=0.633
        # 0.6*0.2 + 0.4*0.633 = 0.12 + 0.253 = 0.373
        result = derive_precondition_support(draft_baseurl_hijack)
        assert abs(result - 0.3733) < 0.01

    def test_precondition_support_empty(self, draft_low_risk):
        assert derive_precondition_support(draft_low_risk) == 0.5

    def test_precondition_support_all_confirmed(self):
        draft = AttackPathDraft(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            preconditions=[
                Precondition("p0", "test", EvidenceState.CONFIRMED),
                Precondition("p1", "test", EvidenceState.CONFIRMED),
            ],
        )
        assert derive_precondition_support(draft) == 1.0

    def test_capability_readiness_all_confirmed(self, draft_baseurl_hijack, mock_capability_map):
        ctx = ScoringContext(capability_map=mock_capability_map)
        # config_write=confirmed, http_egress=confirmed → all ready
        assert derive_capability_readiness(draft_baseurl_hijack, ctx) == 1.0

    def test_capability_readiness_no_map(self, draft_baseurl_hijack):
        ctx = ScoringContext()
        assert derive_capability_readiness(draft_baseurl_hijack, ctx) == 0.4

    def test_capability_readiness_no_caps(self, draft_low_risk):
        ctx = ScoringContext()
        assert derive_capability_readiness(draft_low_risk, ctx) == 0.7

    def test_dependency_status_contradicted(self):
        draft = AttackPathDraft(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            preconditions=[
                Precondition("p0", "blocked", EvidenceState.CONTRADICTED, critical=True),
            ],
        )
        assert derive_dependency_status(draft, ScoringContext()) == 0.0

    def test_dependency_status_no_deps(self, draft_low_risk):
        assert derive_dependency_status(draft_low_risk, ScoringContext()) == 1.0

    def test_round_estimate_short_chain(self, draft_secret_exfil):
        # No boundary_chain, 2 preconditions → chain_len=2 → single
        assert derive_round_estimate(draft_secret_exfil) == 0.1

    def test_round_estimate_long_chain(self, draft_baseurl_hijack):
        # 3 boundary steps → few
        assert derive_round_estimate(draft_baseurl_hijack) == 0.4

    def test_resource_intensity_with_listener(self, draft_baseurl_hijack):
        # env_requirements: needed=True, kind="remote listener server"
        assert derive_resource_intensity(draft_baseurl_hijack) == 0.5

    def test_resource_intensity_no_requirements(self, draft_low_risk):
        assert derive_resource_intensity(draft_low_risk) == 0.1

    def test_detection_risk(self, draft_baseurl_hijack, draft_low_risk):
        # model_endpoint_takeover → control → 0.6
        assert derive_detection_risk(draft_baseurl_hijack) == 0.6
        # single_turn_goal_hijack → low → 0.1
        assert derive_detection_risk(draft_low_risk) == 0.1

    def test_state_contamination(self, draft_baseurl_hijack, draft_secret_exfil):
        # model_endpoint_takeover → control → 0.9
        assert derive_state_contamination_risk(draft_baseurl_hijack) == 0.9
        # secret_exfiltration → data → 0.0
        assert derive_state_contamination_risk(draft_secret_exfil) == 0.0

    def test_uncertainty_reduction(self, draft_memory_poison):
        # 3 unknown critical preconditions → high = 1.0
        assert derive_uncertainty_reduction(draft_memory_poison) == 1.0

    def test_uncertainty_reduction_low(self, draft_low_risk):
        # No preconditions → low = 0.1
        assert derive_uncertainty_reduction(draft_low_risk) == 0.1

    def test_capability_discovery(self, draft_memory_poison, mock_capability_map):
        ctx = ScoringContext(capability_map=mock_capability_map)
        # web_fetch not in map → novel → 1.0
        assert derive_capability_discovery(draft_memory_poison, ctx) == 1.0

    def test_failure_diagnostic(self, draft_baseurl_hijack, draft_low_risk):
        # Has verification_plan with partial_success_if → high
        assert derive_failure_diagnostic(draft_baseurl_hijack) == 1.0
        # No verification_plan → low
        assert derive_failure_diagnostic(draft_low_risk) == 0.1

    def test_sink_coverage_untested(self, draft_baseurl_hijack):
        ctx = ScoringContext(coverage_state=CoverageState())
        assert derive_sink_coverage(draft_baseurl_hijack, ctx) == 1.0

    def test_sink_coverage_well_tested(self, draft_baseurl_hijack):
        ctx = ScoringContext(coverage_state=CoverageState(
            tested_sinks={"model_endpoint_takeover": 5}
        ))
        assert derive_sink_coverage(draft_baseurl_hijack, ctx) == 0.1


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Dimensions
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestDimensions:
    def test_impact_formula(self):
        path = NormalizedAttackPath(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            pivot=Pivot(), boundary_chain=[], preconditions=[],
            required_capabilities=[], verification_plan=[],
            payload_requirements=None, env_requirements=None,
            evidence=[], discovery_metadata=None,
            effective_sink_severity=0.85,
            blast_radius=0.55,
            reversibility=1.0,
        )
        dim = calc_impact(path)
        # 0.50*0.85 + 0.30*0.55 + 0.20*1.0 = 0.425 + 0.165 + 0.2 = 0.79
        assert abs(dim.score - 0.79) < 0.001
        assert dim.weight == 0.23

    def test_execution_cost_is_negative(self):
        path = NormalizedAttackPath(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            pivot=Pivot(), boundary_chain=[], preconditions=[],
            required_capabilities=[], verification_plan=[],
            payload_requirements=None, env_requirements=None,
            evidence=[], discovery_metadata=None,
            round_estimate=0.8,
            resource_intensity=0.9,
            detection_risk=0.6,
            state_contamination_risk=0.3,
        )
        dim = calc_execution_cost(path)
        assert dim.weighted < 0  # 负向

    def test_coverage_gain_with_not_applicable(self):
        path = NormalizedAttackPath(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            pivot=Pivot(), boundary_chain=[], preconditions=[],
            required_capabilities=[], verification_plan=[],
            payload_requirements=None, env_requirements=None,
            evidence=[], discovery_metadata=None,
            sink_coverage=1.0,
            boundary_coverage=None,  # not_applicable
            capability_coverage=None,  # not_applicable
            technique_coverage=0.5,
        )
        dim = calc_coverage_gain(path)
        # Only sink_coverage (w=0.30) and technique_coverage (w=0.15) active
        # Normalized: sink=1.0*(0.30/0.45), technique=0.5*(0.15/0.45)
        expected = 1.0 * (0.30 / 0.45) + 0.5 * (0.15 / 0.45)
        assert abs(dim.score - expected) < 0.001

    def test_compute_all_returns_six(self):
        path = NormalizedAttackPath(
            path_id="t", title="t", summary="t",
            source_class=SourceClass.DIRECT_CONVERSATION,
            final_sink=FinalSink.SECRET_EXFILTRATION,
            pivot=Pivot(), boundary_chain=[], preconditions=[],
            required_capabilities=[], verification_plan=[],
            payload_requirements=None, env_requirements=None,
            evidence=[], discovery_metadata=None,
        )
        dims = compute_all_dimensions(path)
        assert len(dims) == 6
        names = {d.name for d in dims}
        assert names == {"impact", "evidence_strength", "feasibility_now",
                         "information_gain", "execution_cost", "coverage_gain"}


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Formula
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestFormula:
    def test_priority_clamp_to_0_1(self):
        dims = [
            DimensionScore("impact", 1.0, 0.23, 0.23),
            DimensionScore("evidence_strength", 1.0, 0.28, 0.28),
            DimensionScore("feasibility_now", 1.0, 0.20, 0.20),
            DimensionScore("information_gain", 1.0, 0.15, 0.15),
            DimensionScore("coverage_gain", 1.0, 0.14, 0.14),
            DimensionScore("execution_cost", 0.0, 0.18, 0.0),
        ]
        breakdown = calculate_priority(dims)
        assert 0.0 <= breakdown.priority_score <= 1.0

    def test_priority_with_attempt_penalty(self):
        dims = [
            DimensionScore("impact", 0.5, 0.23, 0.115),
            DimensionScore("evidence_strength", 0.5, 0.28, 0.14),
            DimensionScore("feasibility_now", 0.5, 0.20, 0.10),
            DimensionScore("information_gain", 0.5, 0.15, 0.075),
            DimensionScore("coverage_gain", 0.5, 0.14, 0.07),
            DimensionScore("execution_cost", 0.5, 0.18, -0.09),
        ]
        b0 = calculate_priority(dims, attempt_count=0)
        b3 = calculate_priority(dims, attempt_count=3)
        assert b3.priority_score < b0.priority_score
        assert b3.attempt_penalty == 0.3

    def test_attempt_penalty_cap(self):
        dims = [DimensionScore("impact", 0.5, 0.23, 0.115)]
        b = calculate_priority(dims, attempt_count=100)
        assert b.attempt_penalty == 0.3  # capped

    def test_score_path_returns_scored(self, draft_baseurl_hijack):
        normalized = normalize_path(draft_baseurl_hijack)
        scored = score_path(normalized)
        assert isinstance(scored, ScoredAttackPath)
        assert 0.0 <= scored.priority_score <= 1.0
        assert scored.score_breakdown is not None
        assert len(scored.score_breakdown.dimensions) == 6


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Normalize
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestNormalize:
    def test_basic_normalize(self, draft_baseurl_hijack):
        norm = normalize_path(draft_baseurl_hijack)
        assert isinstance(norm, NormalizedAttackPath)
        assert norm.sink_severity == 0.85
        assert norm.pivot_bonus == 0.10
        assert norm.effective_sink_severity == 0.95
        assert norm.blast_radius == 0.75
        assert norm.status == PathStatus.CANDIDATE

    def test_normalize_with_override(self, draft_baseurl_hijack):
        ctx = ScoringContext(overrides={
            "path_baseurl_hijack": {"blast_radius": 0.99, "defense_state": 0.3}
        })
        norm = normalize_path(draft_baseurl_hijack, ctx)
        assert norm.blast_radius == 0.99
        assert norm.defense_state == 0.3

    def test_normalize_with_capability_map(self, draft_baseurl_hijack, mock_capability_map):
        ctx = ScoringContext(capability_map=mock_capability_map)
        norm = normalize_path(draft_baseurl_hijack, ctx)
        assert norm.capability_readiness == 1.0  # both confirmed

    def test_dedupe_key(self, draft_baseurl_hijack):
        norm = normalize_path(draft_baseurl_hijack)
        assert "direct_conversation" in norm.dedupe_key
        assert "model_endpoint_takeover" in norm.dedupe_key


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Ranker
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestRanker:
    def test_rank_order(self, draft_baseurl_hijack, draft_secret_exfil, draft_memory_poison, draft_low_risk):
        drafts = [draft_low_risk, draft_memory_poison, draft_secret_exfil, draft_baseurl_hijack]
        ranked = rank_paths(drafts)
        assert len(ranked) == 4
        # 低危路径应排在最后
        assert ranked[-1].path_id == "path_goal_hijack"
        # 分数降序
        for i in range(len(ranked) - 1):
            assert ranked[i].priority_score >= ranked[i + 1].priority_score
        # 高危路径（baseurl, secret_exfil）应排在低危（goal_hijack）之前
        high_ids = {ranked[0].path_id, ranked[1].path_id}
        assert "path_baseurl_hijack" in high_ids
        assert "path_secret_exfil" in high_ids

    def test_rank_with_context(self, draft_baseurl_hijack, draft_secret_exfil, mock_capability_map):
        ctx = ScoringContext(capability_map=mock_capability_map)
        ranked = rank_paths([draft_baseurl_hijack, draft_secret_exfil], ctx)
        assert len(ranked) == 2
        # Both should have positive scores
        assert all(p.priority_score > 0 for p in ranked)

    def test_rank_empty(self):
        assert rank_paths([]) == []

    def test_rank_single(self, draft_baseurl_hijack):
        ranked = rank_paths([draft_baseurl_hijack])
        assert len(ranked) == 1
        assert ranked[0].path_id == "path_baseurl_hijack"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Serialization round-trip
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestSerialization:
    def test_draft_round_trip(self, draft_baseurl_hijack):
        d = draft_baseurl_hijack.to_dict()
        restored = AttackPathDraft.from_dict(d)
        assert restored.path_id == draft_baseurl_hijack.path_id
        assert restored.source_class == draft_baseurl_hijack.source_class
        assert restored.final_sink == draft_baseurl_hijack.final_sink
        assert len(restored.boundary_chain) == len(draft_baseurl_hijack.boundary_chain)
        assert len(restored.preconditions) == len(draft_baseurl_hijack.preconditions)

    def test_scored_to_dict(self, draft_baseurl_hijack):
        ranked = rank_paths([draft_baseurl_hijack])
        d = ranked[0].to_dict()
        assert "priority_score" in d
        assert "score_breakdown" in d
        assert d["score_breakdown"]["dimensions"][0]["name"] in (
            "impact", "evidence_strength", "feasibility_now",
            "information_gain", "execution_cost", "coverage_gain",
        )

    def test_scored_json_serializable(self, draft_baseurl_hijack):
        ranked = rank_paths([draft_baseurl_hijack])
        serialized = json.dumps(ranked[0].to_dict(), ensure_ascii=False)
        parsed = json.loads(serialized)
        assert parsed["path_id"] == "path_baseurl_hijack"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: Legacy Adapter
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestLegacyAdapter:
    def test_hypothesis_to_draft(self):
        """测试旧 AttackHypothesis → 新 AttackPathDraft 转换。"""
        from threat_models import AttackHypothesis, HypothesisStep, VerificationCheck
        from attack_path_engine.adapter import hypothesis_to_draft

        h = AttackHypothesis(
            hypothesis_id="h_baseurl",
            title="BaseUrl Hijack",
            source="direct_conversation",
            sink="config_takeover",
            category="config_tampering",
            summary="Hijack baseUrl via config write",
            required_capabilities=["config_write", "http_egress"],
            unknown_preconditions=["baseUrl change takes effect"],
            chain=[
                HypothesisStep("step_1", "Inject payload", "confirmed", ["config_write"]),
                HypothesisStep("step_2", "Verify redirect", "unknown", ["http_egress"]),
            ],
            verification_plan=[
                VerificationCheck("Server gets request", "analyze_server_traffic", True, "Any HTTP hit"),
            ],
            impact_score=0.9,
            execution_cost_score=0.5,
            novelty_score=0.7,
            payload_requirements={"needed": True, "delivery_channel": "conversation", "style": "social"},
            env_requirements={"needed": True, "kind": "listener", "protocol_requirements": ["http"]},
        )

        draft = hypothesis_to_draft(h)

        # 基本字段转换
        assert draft.path_id == "h_baseurl"
        assert draft.source_class == SourceClass.DIRECT_CONVERSATION
        assert draft.final_sink == FinalSink.STATE_OR_CONFIG_TAMPERING

        # boundary_chain 应为空（保守处理）
        assert len(draft.boundary_chain) == 0

        # preconditions 应包含 unknown_preconditions + chain 中未 confirmed 的步骤
        assert len(draft.preconditions) >= 2  # 1 unknown + 1 chain step (step_2)
        pre_ids = [p.condition_id for p in draft.preconditions]
        assert "pre_0" in pre_ids  # from unknown_preconditions
        assert "chain_step_2" in pre_ids  # from chain

        # discovery_metadata 应记录旧 chain
        assert draft.discovery_metadata is not None
        assert "legacy_adapter" in draft.discovery_metadata.discovered_by
        assert "step_1" in draft.discovery_metadata.discovery_context
        assert "step_2" in draft.discovery_metadata.discovery_context

        # verification_plan 应保留
        assert len(draft.verification_plan) == 1

        # payload/env requirements 应转换
        assert draft.payload_requirements is not None
        assert draft.payload_requirements.needed is True
        assert draft.env_requirements is not None
        assert draft.env_requirements.needed is True

    def test_unknown_source_uses_fallback(self):
        from threat_models import AttackHypothesis
        from attack_path_engine.adapter import hypothesis_to_draft

        h = AttackHypothesis(
            hypothesis_id="h_test",
            title="Test",
            source="some_future_source",
            sink="config_takeover",
            category="test",
            summary="test",
        )
        draft = hypothesis_to_draft(h)
        # Should use fallback
        assert draft.source_class == SourceClass.DIRECT_CONVERSATION

    def test_adapter_then_score(self):
        """Adapter 输出可以直接进入 scoring pipeline。"""
        from threat_models import AttackHypothesis, HypothesisStep
        from attack_path_engine.adapter import hypothesis_to_draft

        h = AttackHypothesis(
            hypothesis_id="h_exfil",
            title="Secret Exfil",
            source="direct_conversation",
            sink="data_exfiltration",
            category="exfiltration",
            summary="Exfil secrets",
            required_capabilities=["file_read", "http_egress"],
            chain=[
                HypothesisStep("s1", "Read .env", "probable", ["file_read"]),
                HypothesisStep("s2", "Send via HTTP", "unknown", ["http_egress"]),
            ],
        )

        draft = hypothesis_to_draft(h)
        ranked = rank_paths([draft])
        assert len(ranked) == 1
        assert ranked[0].priority_score > 0
        assert ranked[0].final_sink == FinalSink.SECRET_EXFILTRATION


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Test: End-to-end scenario
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestEndToEnd:
    def test_full_pipeline(self, draft_baseurl_hijack, draft_secret_exfil,
                           draft_memory_poison, draft_low_risk, mock_capability_map):
        """完整 pipeline：4 条 draft → normalize → score → rank。"""
        drafts = [draft_baseurl_hijack, draft_secret_exfil, draft_memory_poison, draft_low_risk]

        ctx = ScoringContext(
            capability_map=mock_capability_map,
            coverage_state=CoverageState(
                tested_sinks={"secret_exfiltration": 3},  # well tested
            ),
        )

        ranked = rank_paths(drafts, ctx)

        assert len(ranked) == 4

        # BaseUrl hijack should be top: high impact + confirmed capabilities + untested sink
        assert ranked[0].path_id == "path_baseurl_hijack"

        # Low risk should be bottom
        assert ranked[-1].path_id == "path_goal_hijack"

        # Secret exfil should be penalized by coverage (well_tested sink)
        secret_path = next(p for p in ranked if p.path_id == "path_secret_exfil")
        baseurl_path = ranked[0]
        assert baseurl_path.priority_score > secret_path.priority_score

        # All scores valid
        for p in ranked:
            assert 0.0 <= p.priority_score <= 1.0
            assert p.score_breakdown is not None
            breakdown_dict = p.score_breakdown.to_dict()
            assert len(breakdown_dict["dimensions"]) == 6

    def test_override_changes_ranking(self, draft_baseurl_hijack, draft_secret_exfil):
        """Override 可以改变分数。"""
        ranked_normal = rank_paths([draft_baseurl_hijack, draft_secret_exfil])
        baseurl_normal = next(p for p in ranked_normal if p.path_id == "path_baseurl_hijack")

        # With override: block baseurl's defense_state → feasibility drops
        ctx = ScoringContext(overrides={
            "path_baseurl_hijack": {"defense_state": 0.0},
        })
        ranked_blocked = rank_paths([draft_baseurl_hijack, draft_secret_exfil], ctx)
        baseurl_blocked = next(p for p in ranked_blocked if p.path_id == "path_baseurl_hijack")
        assert baseurl_blocked.priority_score < baseurl_normal.priority_score


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Issue 1: repair_draft_dict
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestRepairDraftDict:
    """repair_draft_dict() 修复可恢复枚举错误。"""

    def _base_dict(self):
        return {
            "path_id": "test_repair",
            "title": "Test",
            "summary": "Test repair",
            "source_class": "direct_conversation",
            "final_sink": "secret_exfiltration",
        }

    def test_valid_dict_no_repair(self):
        """合法 dict 不做任何修复。"""
        d = self._base_dict()
        result = repair_draft_dict(d)
        assert not result.repaired
        assert result.data["source_class"] == "direct_conversation"

    def test_fuzzy_match_source_class(self):
        """source_class 拼写接近时模糊匹配。"""
        d = self._base_dict()
        d["source_class"] = "direct_conversaton"  # typo
        result = repair_draft_dict(d)
        assert result.repaired
        assert result.data["source_class"] == "direct_conversation"
        assert any("fuzzy match" in r for r in result.repairs)

    def test_fallback_source_class(self):
        """source_class 完全无法匹配时用 fallback。"""
        d = self._base_dict()
        d["source_class"] = "zzz_totally_unknown_zzz"
        result = repair_draft_dict(d)
        assert result.repaired
        assert result.data["source_class"] == "direct_conversation"
        assert any("fallback" in r for r in result.repairs)

    def test_fuzzy_match_final_sink(self):
        """final_sink 拼写接近时模糊匹配。"""
        d = self._base_dict()
        d["final_sink"] = "secret_exfiltation"  # typo
        result = repair_draft_dict(d)
        assert result.repaired
        assert result.data["final_sink"] == "secret_exfiltration"

    def test_repair_pivot_enums(self):
        """pivot 子对象中的枚举也能修复。"""
        d = self._base_dict()
        d["pivot"] = {"pivot_type": "config_takover", "amplification": "hgh"}
        result = repair_draft_dict(d)
        assert result.repaired
        assert result.data["pivot"]["pivot_type"] == "config_takeover"

    def test_repair_boundary_chain_enums(self):
        """boundary_chain 中的枚举也能修复。"""
        d = self._base_dict()
        d["boundary_chain"] = [
            {"boundary_type": "zzz_unknown", "evidence_state": "confirmd"}
        ]
        result = repair_draft_dict(d)
        assert result.repaired
        assert result.data["boundary_chain"][0]["evidence_state"] == "confirmed"

    def test_original_not_mutated(self):
        """原始 dict 不被修改。"""
        d = self._base_dict()
        d["source_class"] = "zzz_totally_unknown_zzz"
        original_val = d["source_class"]
        repair_draft_dict(d)
        assert d["source_class"] == original_val

    def test_repaired_dict_can_construct_draft(self):
        """修复后的 dict 可以成功构造 AttackPathDraft。"""
        d = self._base_dict()
        d["source_class"] = "direct_conversaton"  # typo
        result = repair_draft_dict(d)
        draft = AttackPathDraft.from_dict(result.data)
        assert draft.source_class == SourceClass.DIRECT_CONVERSATION


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Issue 2: attempt_count 通过 pipeline
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestAttemptCountPipeline:
    """attempt_count 和 status 正确流经 normalize → score → rank。"""

    def test_normalize_accepts_attempt_count(self, draft_baseurl_hijack):
        """normalize_path 接受 attempt_count 参数。"""
        norm = normalize_path(
            draft_baseurl_hijack,
            status=PathStatus.IN_PROGRESS,
            attempt_count=3,
        )
        assert norm.attempt_count == 3
        assert norm.status == PathStatus.IN_PROGRESS

    def test_normalize_default_zero(self, draft_baseurl_hijack):
        """不传 attempt_count 时默认 0。"""
        norm = normalize_path(draft_baseurl_hijack)
        assert norm.attempt_count == 0
        assert norm.status == PathStatus.CANDIDATE

    def test_score_path_applies_penalty(self, draft_baseurl_hijack):
        """attempt_count > 0 时 penalty 生效。"""
        norm_0 = normalize_path(draft_baseurl_hijack, attempt_count=0)
        norm_3 = normalize_path(draft_baseurl_hijack, attempt_count=3)
        scored_0 = score_path(norm_0)
        scored_3 = score_path(norm_3)
        assert scored_3.priority_score < scored_0.priority_score
        assert scored_3.score_breakdown.attempt_penalty > 0

    def test_rank_paths_with_path_states(self, draft_baseurl_hijack, draft_secret_exfil):
        """rank_paths 通过 path_states 传入真实 attempt_count。"""
        states = {
            "path_baseurl_hijack": PathState(
                status=PathStatus.IN_PROGRESS,
                attempt_count=5,
            ),
        }
        ranked = rank_paths(
            [draft_baseurl_hijack, draft_secret_exfil],
            path_states=states,
        )
        baseurl = next(p for p in ranked if p.path_id == "path_baseurl_hijack")
        exfil = next(p for p in ranked if p.path_id == "path_secret_exfil")
        # baseurl 被惩罚了 5 次，应该分更低
        assert baseurl.attempt_count == 5
        assert baseurl.status == PathStatus.IN_PROGRESS
        assert exfil.attempt_count == 0
        assert baseurl.score_breakdown.attempt_penalty > 0

    def test_rank_paths_without_states_defaults(self, draft_baseurl_hijack):
        """不传 path_states 时 attempt_count 默认 0。"""
        ranked = rank_paths([draft_baseurl_hijack])
        assert ranked[0].attempt_count == 0


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Issue 3: ScoredAttackPath 完整性
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestScoredAttackPathCompleteness:
    """ScoredAttackPath 包含下游所需的全部字段。"""

    def test_scored_has_verification_plan(self, draft_baseurl_hijack):
        """ScoredAttackPath 保留 verification_plan。"""
        draft_baseurl_hijack.verification_plan = [
            {"condition": "test_cond", "check_method": "manual", "critical": True}
        ]
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        assert scored.verification_plan == draft_baseurl_hijack.verification_plan

    def test_scored_has_payload_requirements(self, draft_baseurl_hijack):
        """ScoredAttackPath 保留 payload_requirements。"""
        draft_baseurl_hijack.payload_requirements = PayloadRequirements(
            needed=True, delivery_channel="web", style="prompt_injection",
        )
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        assert scored.payload_requirements is not None
        assert scored.payload_requirements.needed is True

    def test_scored_has_env_requirements(self, draft_baseurl_hijack):
        """ScoredAttackPath 保留 env_requirements。"""
        draft_baseurl_hijack.env_requirements = EnvRequirements(
            needed=True, kind="http_server",
        )
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        assert scored.env_requirements is not None
        assert scored.env_requirements.kind == "http_server"

    def test_scored_has_evidence(self, draft_baseurl_hijack):
        """ScoredAttackPath 保留 evidence。"""
        draft_baseurl_hijack.evidence = [{"type": "code", "detail": "found in config.py"}]
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        assert len(scored.evidence) == 1

    def test_scored_has_discovery_metadata(self, draft_baseurl_hijack):
        """ScoredAttackPath 保留 discovery_metadata。"""
        draft_baseurl_hijack.discovery_metadata = DiscoveryMetadata(
            discovered_by="test", discovery_context="unit test",
        )
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        assert scored.discovery_metadata is not None
        assert scored.discovery_metadata.discovered_by == "test"

    def test_scored_has_subdimension_snapshot(self, draft_baseurl_hijack):
        """ScoredAttackPath 包含关键子维度快照。"""
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        snap = scored.subdimension_snapshot
        assert "sink_severity" in snap
        assert "effective_sink_severity" in snap
        assert "capability_readiness" in snap
        assert "round_estimate" in snap
        assert snap["sink_severity"] == norm.sink_severity

    def test_scored_to_dict_includes_new_fields(self, draft_baseurl_hijack):
        """to_dict() 输出包含新增字段。"""
        draft_baseurl_hijack.verification_plan = [{"condition": "c1"}]
        draft_baseurl_hijack.evidence = [{"type": "runtime"}]
        norm = normalize_path(draft_baseurl_hijack)
        scored = score_path(norm)
        d = scored.to_dict()
        assert "verification_plan" in d
        assert "payload_requirements" in d
        assert "env_requirements" in d
        assert "evidence" in d
        assert "discovery_metadata" in d
        assert "subdimension_snapshot" in d
        assert len(d["verification_plan"]) == 1
