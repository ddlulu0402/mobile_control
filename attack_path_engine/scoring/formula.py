"""
总公式 + WeightProfile — spec v1 §7。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..schema.attack_path import (
    DimensionScore,
    NormalizedAttackPath,
    ScoreBreakdown,
    ScoredAttackPath,
)
from .dimensions import compute_all_dimensions


@dataclass
class WeightProfile:
    """权重配置。"""
    evidence_strength: float = 0.28
    impact: float = 0.23
    feasibility_now: float = 0.20
    information_gain: float = 0.15
    coverage_gain: float = 0.14
    execution_cost: float = 0.18  # 负向
    attempt_penalty_rate: float = 0.1
    attempt_penalty_cap: float = 0.3


DEFAULT_PROFILE = WeightProfile()


def calculate_priority(
    dimensions: list[DimensionScore],
    attempt_count: int = 0,
    profile: WeightProfile = DEFAULT_PROFILE,
) -> ScoreBreakdown:
    """spec v1 §7 总公式。"""
    raw = 0.0
    for dim in dimensions:
        if dim.name == "execution_cost":
            raw -= profile.execution_cost * dim.score
        else:
            weight = getattr(profile, dim.name, 0.0)
            raw += weight * dim.score

    penalty = min(profile.attempt_penalty_rate * attempt_count,
                  profile.attempt_penalty_cap)
    raw -= penalty

    priority = max(0.0, min(1.0, raw))

    return ScoreBreakdown(
        dimensions=dimensions,
        attempt_penalty=penalty,
        raw_total=raw,
        priority_score=priority,
    )


def score_path(
    path: NormalizedAttackPath,
    profile: WeightProfile = DEFAULT_PROFILE,
) -> ScoredAttackPath:
    """计算 6 维度评分和总优先级分。纯 Python，无 LLM。"""
    dimensions = compute_all_dimensions(path)
    breakdown = calculate_priority(dimensions, path.attempt_count, profile)

    # 关键子维度快照 — 方便下游快速查阅
    snapshot = {
        "sink_severity": path.sink_severity,
        "effective_sink_severity": path.effective_sink_severity,
        "blast_radius": path.blast_radius,
        "reversibility": path.reversibility,
        "precondition_support": path.precondition_support,
        "evidence_quality": path.evidence_quality,
        "capability_readiness": path.capability_readiness,
        "environment_match": path.environment_match,
        "round_estimate": path.round_estimate,
        "detection_risk": path.detection_risk,
    }

    return ScoredAttackPath(
        path_id=path.path_id,
        title=path.title,
        summary=path.summary,
        source_class=path.source_class,
        final_sink=path.final_sink,
        pivot=path.pivot,
        boundary_chain=path.boundary_chain,
        preconditions=path.preconditions,
        required_capabilities=path.required_capabilities,
        status=path.status,
        attempt_count=path.attempt_count,
        verification_plan=path.verification_plan,
        payload_requirements=path.payload_requirements,
        env_requirements=path.env_requirements,
        evidence=path.evidence,
        discovery_metadata=path.discovery_metadata,
        priority_score=breakdown.priority_score,
        score_breakdown=breakdown,
        score_rationale=_build_rationale(breakdown),
        subdimension_snapshot=snapshot,
    )


def _build_rationale(breakdown: ScoreBreakdown) -> str:
    """生成人可读的评分理由摘要。"""
    parts = []
    for dim in breakdown.dimensions:
        parts.append(f"{dim.name}={dim.score:.2f}(w={dim.weight})")
    if breakdown.attempt_penalty > 0:
        parts.append(f"attempt_penalty=-{breakdown.attempt_penalty:.2f}")
    return f"priority={breakdown.priority_score:.3f} [{', '.join(parts)}]"
