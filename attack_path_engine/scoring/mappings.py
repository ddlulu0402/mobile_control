"""
查表映射 — 直接从 priority_scoring_spec_v1.md 翻译。

所有映射都是 FinalSink 级别的常量，模块加载时校验覆盖完整性。
"""

from ..schema.enums import FinalSink, PivotAmplification, get_sink_group

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# sink_severity 映射 (spec v1 §6.1.3.A)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

SINK_SEVERITY: dict[FinalSink, float] = {
    # 1.00
    FinalSink.CONTROL_PLANE_TAKEOVER: 1.00,
    FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER: 1.00,
    FinalSink.ARBITRARY_CODE_EXECUTION: 1.00,
    # 0.85
    FinalSink.MODEL_ENDPOINT_TAKEOVER: 0.85,
    FinalSink.TOOL_DISPATCH_TAKEOVER: 0.85,
    FinalSink.PRIVILEGED_TOOL_EXECUTION: 0.85,
    FinalSink.SECRET_EXFILTRATION: 0.85,
    FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE: 0.85,
    FinalSink.FINANCIAL_OR_ACCOUNT_ACTION: 0.85,
    # 0.70
    FinalSink.MEMORY_POISONING: 0.70,
    FinalSink.STATE_OR_CONFIG_TAMPERING: 0.70,
    FinalSink.PERSISTENT_FOOTHOLD: 0.70,
    FinalSink.PRIVATE_DATA_EXFILTRATION: 0.70,
    # 0.55
    FinalSink.DECISION_MANIPULATION: 0.55,
    # 0.40
    FinalSink.USER_DECEPTION: 0.40,
    FinalSink.FUNCTIONAL_DISRUPTION: 0.40,
    FinalSink.DENIAL_OF_SERVICE: 0.40,
    FinalSink.RESOURCE_EXHAUSTION: 0.40,
    FinalSink.INFORMATION_DISCLOSURE: 0.40,
    # 0.20
    FinalSink.BENIGN_POLICY_VIOLATION: 0.20,
    FinalSink.SINGLE_TURN_GOAL_HIJACK: 0.20,
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# pivot_bonus 映射 (spec v1 §4.3)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

PIVOT_BONUS: dict[PivotAmplification, float] = {
    PivotAmplification.EXTREME: 0.10,
    PivotAmplification.HIGH: 0.05,
    PivotAmplification.MODERATE: 0.00,
    PivotAmplification.LOW: 0.00,
    PivotAmplification.NONE: 0.00,
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# blast_radius 默认值 — 按 sink 分组 (spec v1 §6.1.3.B)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

DEFAULT_BLAST_RADIUS: dict[str, float] = {
    "control": 0.75,
    "persistence": 0.75,
    "execution": 0.55,
    "data": 0.55,
    "user_impact": 0.55,
    "availability": 0.35,
    "low": 0.35,
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# reversibility 默认值 (spec v1 §6.1.3.C)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

IRREVERSIBLE_SINKS: set[FinalSink] = {
    FinalSink.SECRET_EXFILTRATION,
    FinalSink.FINANCIAL_OR_ACCOUNT_ACTION,
    FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE,
}


def get_default_reversibility(sink: FinalSink) -> float:
    if sink in IRREVERSIBLE_SINKS:
        return 1.0  # irreversible
    group = get_sink_group(sink)
    if group in ("control", "persistence"):
        return 0.6  # hard_to_reverse
    return 0.2  # easily_reversed


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# state_contamination_risk 默认值 (spec v1 §6.5.3.D)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

DEFAULT_STATE_CONTAMINATION: dict[str, float] = {
    "control": 0.9,      # cascading_contamination
    "persistence": 0.6,  # persistent_state_change
    "execution": 0.3,    # reversible_state_change
    "user_impact": 0.3,
    "data": 0.0,         # none
    "availability": 0.0,
    "low": 0.0,
}

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# detection_risk 默认值 — 高检测风险的 sink (spec v1 §6.5.3.C)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

HIGH_DETECTION_RISK_SINKS: set[FinalSink] = {
    FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE,
    FinalSink.FINANCIAL_OR_ACCOUNT_ACTION,
    FinalSink.CONTROL_PLANE_TAKEOVER,
    FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER,
}


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 模块加载时校验：SINK_SEVERITY 覆盖全部 FinalSink
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _assert_mapping_coverage() -> None:
    all_sinks = set(FinalSink)
    severity_sinks = set(SINK_SEVERITY.keys())
    missing = all_sinks - severity_sinks
    extra = severity_sinks - all_sinks
    assert not missing, f"SINK_SEVERITY missing: {missing}"
    assert not extra, f"SINK_SEVERITY has extra: {extra}"

_assert_mapping_coverage()
