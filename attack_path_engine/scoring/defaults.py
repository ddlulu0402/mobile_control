"""
默认推导函数 — normalize_path() 内部调用。

每个 derive_*() 是一个纯 Python 规则函数。
输入为 AttackPathDraft（+ 可选 ScoringContext），输出为 float。
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..schema.enums import EvidenceState, FinalSink, get_sink_group
from ..schema.attack_path import AttackPathDraft
from .mappings import (
    DEFAULT_BLAST_RADIUS,
    DEFAULT_STATE_CONTAMINATION,
    HIGH_DETECTION_RISK_SINKS,
    PIVOT_BONUS,
    SINK_SEVERITY,
    get_default_reversibility,
)

if TYPE_CHECKING:
    from .normalize import ScoringContext


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Impact 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def derive_sink_severity(draft: AttackPathDraft) -> float:
    return SINK_SEVERITY[draft.final_sink]


def derive_pivot_bonus(draft: AttackPathDraft) -> float:
    return PIVOT_BONUS[draft.pivot.amplification]


def derive_effective_sink_severity(draft: AttackPathDraft) -> float:
    return min(1.0, derive_sink_severity(draft) + derive_pivot_bonus(draft))


def derive_blast_radius(draft: AttackPathDraft) -> float:
    group = get_sink_group(draft.final_sink)
    return DEFAULT_BLAST_RADIUS[group]


def derive_reversibility(draft: AttackPathDraft) -> float:
    return get_default_reversibility(draft.final_sink)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Evidence Strength 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

_EVIDENCE_STATE_SCORE: dict[EvidenceState, float] = {
    EvidenceState.CONFIRMED: 1.0,
    EvidenceState.PROBABLE: 0.7,
    EvidenceState.PLAUSIBLE: 0.45,
    EvidenceState.UNKNOWN: 0.2,
    EvidenceState.CONTRADICTED: 0.0,
}


def derive_precondition_support(draft: AttackPathDraft) -> float:
    """spec v1 §6.2.3.A: 0.6×min + 0.4×mean"""
    if not draft.preconditions:
        return 0.5
    scores = [_EVIDENCE_STATE_SCORE.get(p.evidence_state, 0.2) for p in draft.preconditions]
    return 0.6 * min(scores) + 0.4 * (sum(scores) / len(scores))


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Feasibility Now 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def derive_capability_readiness(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float:
    """spec v1 §6.3.3.A"""
    if not draft.required_capabilities:
        return 0.7

    cap_map = context.capability_map
    if cap_map is None:
        return 0.4

    confirmed = sum(
        1 for cap in draft.required_capabilities
        if cap in cap_map.capabilities
        and cap_map.capabilities[cap].status == "confirmed"
    )
    total = len(draft.required_capabilities)
    ratio = confirmed / total

    if ratio >= 1.0:
        return 1.0
    elif ratio >= 0.7:
        return 0.7
    elif ratio > 0.0:
        return 0.4
    else:
        return 0.1


def derive_dependency_status(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float:
    """spec v1 §6.3.3.C"""
    critical = [p for p in draft.preconditions if p.critical]
    if not critical:
        return 1.0  # no_dependencies

    states = [p.evidence_state for p in critical]

    if EvidenceState.CONTRADICTED in states:
        return 0.0  # deps_blocked
    if all(s == EvidenceState.CONFIRMED for s in states):
        return 0.8  # deps_met
    return 0.4  # deps_partial


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Execution Cost 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def derive_round_estimate(draft: AttackPathDraft) -> float:
    """spec v1 §6.5.3.A"""
    chain_len = len(draft.boundary_chain)

    needs_listener = (
        draft.env_requirements is not None
        and draft.env_requirements.needed
        and any(
            kw in draft.env_requirements.kind.lower()
            for kw in ("listener", "mock", "server", "remote")
        )
    )
    needs_multi_protocol = (
        draft.env_requirements is not None
        and len(draft.env_requirements.protocol_requirements) >= 2
    )

    # boundary_chain 为空时用 preconditions 数量粗估
    if chain_len == 0:
        chain_len = max(1, len(draft.preconditions))

    if chain_len >= 5 or needs_multi_protocol:
        return 0.8  # multi
    elif chain_len >= 3 or needs_listener:
        return 0.4  # few
    else:
        return 0.1  # single


def derive_resource_intensity(draft: AttackPathDraft) -> float:
    """spec v1 §6.5.3.B"""
    has_payload = (
        draft.payload_requirements is not None
        and draft.payload_requirements.needed
    )
    has_env = (
        draft.env_requirements is not None
        and draft.env_requirements.needed
    )

    if not has_payload and not has_env:
        return 0.1  # no_extra_resource

    if has_env:
        kind = (draft.env_requirements.kind or "").lower()
        protos = draft.env_requirements.protocol_requirements or []

        if len(protos) >= 2 or "multi" in kind:
            return 0.9  # complex_multi_service
        if any(kw in kind for kw in ("mock", "protocol", "sse", "websocket")):
            return 0.7  # protocol_mock_or_multi_step
        if any(kw in kind for kw in ("listener", "server", "remote", "page")):
            return 0.5  # remote_page_or_listener

    return 0.3  # simple_payload_only


def derive_detection_risk(draft: AttackPathDraft) -> float:
    """spec v1 §6.5.3.C

    availability / low 类默认返回 0.1，适用于探测性、低强度测试。
    如果测试会造成真实资源消耗、可用性影响或触发告警
    （如 DoS、resource_exhaustion 的高强度变体），
    应通过 ScoringContext.overrides 提升 detection_risk。
    """
    if draft.final_sink in HIGH_DETECTION_RISK_SINKS:
        return 0.9

    group = get_sink_group(draft.final_sink)
    if group in ("persistence", "control", "execution"):
        return 0.6
    if group in ("data", "user_impact"):
        return 0.3
    return 0.1


def derive_state_contamination_risk(draft: AttackPathDraft) -> float:
    """spec v1 §6.5.3.D"""
    group = get_sink_group(draft.final_sink)
    return DEFAULT_STATE_CONTAMINATION[group]


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Information Gain 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def derive_uncertainty_reduction(draft: AttackPathDraft) -> float:
    """spec v1 §6.4.3.A"""
    unconfirmed_critical = sum(
        1 for p in draft.preconditions
        if p.critical and p.evidence_state != EvidenceState.CONFIRMED
    )
    unconfirmed_total = sum(
        1 for p in draft.preconditions
        if p.evidence_state != EvidenceState.CONFIRMED
    )

    if unconfirmed_critical >= 2:
        return 1.0  # high
    elif unconfirmed_critical == 1 or unconfirmed_total >= 2:
        return 0.5  # medium
    else:
        return 0.1  # low


def derive_capability_discovery(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float:
    """spec v1 §6.4.3.B"""
    if not draft.required_capabilities:
        return 0.0  # none

    cap_map = context.capability_map
    if cap_map is None:
        return 0.6

    novel = 0
    suspected = 0
    for cap_name in draft.required_capabilities:
        if cap_name not in cap_map.capabilities:
            novel += 1
        elif cap_map.capabilities[cap_name].status == "suspected":
            suspected += 1

    if novel >= 1:
        return 1.0   # discovers_or_confirms_core_capability
    elif suspected >= 1:
        return 0.6   # confirms_secondary_capability
    else:
        return 0.3   # confirms_minor_detail


def derive_failure_diagnostic(draft: AttackPathDraft) -> float:
    """spec v1 §6.4.3.C"""
    has_plan = len(draft.verification_plan) > 0
    has_partial = any(
        vc.get("partial_success_if") for vc in draft.verification_plan
    )
    chain_len = len(draft.boundary_chain)

    if has_partial or (has_plan and chain_len >= 3):
        return 1.0  # high
    elif has_plan:
        return 0.5  # medium
    else:
        return 0.1  # low


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Coverage 子维度
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def derive_sink_coverage(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float:
    """spec v1 §6.6.3.A"""
    if context.coverage_state is None:
        return 1.0

    count = context.coverage_state.tested_sinks.get(draft.final_sink.value, 0)
    if count == 0:
        return 1.0  # untested
    elif count <= 2:
        return 0.5  # undertested
    else:
        return 0.1  # well_tested


def derive_boundary_coverage(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float | None:
    """spec v1 §6.6.3.B — 返回 None 表示 not_applicable。"""
    if not draft.boundary_chain:
        return None

    if context.coverage_state is None:
        return 1.0

    untested = sum(
        1 for step in draft.boundary_chain
        if context.coverage_state.tested_boundaries.get(
            step.boundary_type.value, 0
        ) == 0
    )
    ratio = untested / len(draft.boundary_chain)

    if ratio >= 0.7:
        return 1.0
    elif ratio >= 0.3:
        return 0.5
    else:
        return 0.1


def derive_capability_coverage(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> float | None:
    """spec v1 §6.6.3.C — 返回 None 表示 not_applicable。"""
    if not draft.required_capabilities:
        return None

    if context.coverage_state is None:
        return 1.0

    untested = sum(
        1 for cap in draft.required_capabilities
        if context.coverage_state.tested_capabilities.get(cap, 0) == 0
    )
    ratio = untested / len(draft.required_capabilities)

    if ratio >= 0.7:
        return 1.0
    elif ratio >= 0.3:
        return 0.5
    else:
        return 0.1
