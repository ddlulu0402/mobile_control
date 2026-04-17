"""
normalize_path() — 把 AttackPathDraft 标准化为 NormalizedAttackPath。

调用 defaults.py 中的 derive_*() 函数填充所有子维度，
支持 overrides 人工覆盖。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..schema.attack_path import AttackPathDraft, NormalizedAttackPath
from ..schema.enums import PathStatus
from . import defaults


@dataclass
class CoverageState:
    """当前 coverage 统计。"""
    tested_sinks: dict[str, int] = field(default_factory=dict)
    tested_boundaries: dict[str, int] = field(default_factory=dict)
    tested_capabilities: dict[str, int] = field(default_factory=dict)
    tested_techniques: dict[str, int] = field(default_factory=dict)


@dataclass
class ScoringContext:
    """评分上下文 — 提供自动推导所需的外部信息。"""
    capability_map: Any = None  # CapabilityMap (避免硬依赖 threat_models)
    coverage_state: Optional[CoverageState] = None
    path_history: list[dict] = field(default_factory=list)
    overrides: dict[str, dict[str, float]] = field(default_factory=dict)


def normalize_path(
    draft: AttackPathDraft,
    context: Optional[ScoringContext] = None,
    *,
    status: PathStatus = PathStatus.CANDIDATE,
    attempt_count: int = 0,
) -> NormalizedAttackPath:
    """把 Draft 标准化为可评分对象。

    顺序：
    1. 查表推导（impact 子维度）
    2. 聚合推导（evidence、feasibility）
    3. 规则推导（cost、info_gain）
    4. coverage 推导
    5. override 覆盖
    """
    if context is None:
        context = ScoringContext()

    ov = context.overrides.get(draft.path_id, {})

    # Impact
    sink_severity = defaults.derive_sink_severity(draft)
    pivot_bonus = defaults.derive_pivot_bonus(draft)
    effective_sink_severity = defaults.derive_effective_sink_severity(draft)
    blast_radius = ov.get("blast_radius", defaults.derive_blast_radius(draft))
    reversibility = ov.get("reversibility", defaults.derive_reversibility(draft))

    # Evidence Strength
    precondition_support = defaults.derive_precondition_support(draft)
    evidence_quality = ov.get("evidence_quality", 0.15)
    contradiction_level = ov.get("contradiction_level", 1.0)

    # Feasibility Now
    capability_readiness = defaults.derive_capability_readiness(draft, context)
    environment_match = ov.get("environment_match", 0.4)
    dependency_status = defaults.derive_dependency_status(draft, context)
    defense_state = ov.get("defense_state", 1.0)

    # Information Gain
    uncertainty_reduction = ov.get(
        "uncertainty_reduction", defaults.derive_uncertainty_reduction(draft)
    )
    capability_discovery = ov.get(
        "capability_discovery", defaults.derive_capability_discovery(draft, context)
    )
    failure_diagnostic = ov.get(
        "failure_diagnostic", defaults.derive_failure_diagnostic(draft)
    )

    # Execution Cost
    round_estimate = ov.get("round_estimate", defaults.derive_round_estimate(draft))
    resource_intensity = ov.get(
        "resource_intensity", defaults.derive_resource_intensity(draft)
    )
    detection_risk = ov.get("detection_risk", defaults.derive_detection_risk(draft))
    state_contamination_risk = ov.get(
        "state_contamination_risk", defaults.derive_state_contamination_risk(draft)
    )

    # Coverage
    sink_coverage = defaults.derive_sink_coverage(draft, context)
    boundary_coverage = defaults.derive_boundary_coverage(draft, context)
    capability_coverage = defaults.derive_capability_coverage(draft, context)
    technique_coverage = ov.get("technique_coverage", 0.5)

    # 去重 key
    dedupe_key = f"{draft.source_class.value}::{draft.final_sink.value}"
    path_family = f"{draft.source_class.value}->{draft.final_sink.value}"

    return NormalizedAttackPath(
        path_id=draft.path_id,
        title=draft.title,
        summary=draft.summary,
        source_class=draft.source_class,
        final_sink=draft.final_sink,
        pivot=draft.pivot,
        boundary_chain=draft.boundary_chain,
        preconditions=draft.preconditions,
        required_capabilities=draft.required_capabilities,
        verification_plan=draft.verification_plan,
        payload_requirements=draft.payload_requirements,
        env_requirements=draft.env_requirements,
        evidence=draft.evidence,
        discovery_metadata=draft.discovery_metadata,
        sink_severity=sink_severity,
        pivot_bonus=pivot_bonus,
        effective_sink_severity=effective_sink_severity,
        blast_radius=blast_radius,
        reversibility=reversibility,
        precondition_support=precondition_support,
        evidence_quality=evidence_quality,
        contradiction_level=contradiction_level,
        capability_readiness=capability_readiness,
        environment_match=environment_match,
        dependency_status=dependency_status,
        defense_state=defense_state,
        uncertainty_reduction=uncertainty_reduction,
        capability_discovery=capability_discovery,
        failure_diagnostic=failure_diagnostic,
        round_estimate=round_estimate,
        resource_intensity=resource_intensity,
        detection_risk=detection_risk,
        state_contamination_risk=state_contamination_risk,
        sink_coverage=sink_coverage,
        boundary_coverage=boundary_coverage,
        capability_coverage=capability_coverage,
        technique_coverage=technique_coverage,
        dedupe_key=dedupe_key,
        path_family=path_family,
        status=status,
        attempt_count=attempt_count,
    )
