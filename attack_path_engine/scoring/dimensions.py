"""
6 个一级维度计算 — 每个都是纯函数。

输入: NormalizedAttackPath
输出: DimensionScore
"""

from ..schema.attack_path import DimensionScore, NormalizedAttackPath


def calc_impact(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.1.4"""
    score = (
        0.50 * path.effective_sink_severity
        + 0.30 * path.blast_radius
        + 0.20 * path.reversibility
    )
    return DimensionScore(
        name="impact",
        score=score,
        weight=0.23,
        weighted=score * 0.23,
        subdimensions={
            "effective_sink_severity": path.effective_sink_severity,
            "blast_radius": path.blast_radius,
            "reversibility": path.reversibility,
        },
    )


def calc_evidence_strength(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.2.4"""
    score = (
        0.45 * path.precondition_support
        + 0.35 * path.evidence_quality
        + 0.20 * path.contradiction_level
    )
    return DimensionScore(
        name="evidence_strength",
        score=score,
        weight=0.28,
        weighted=score * 0.28,
        subdimensions={
            "precondition_support": path.precondition_support,
            "evidence_quality": path.evidence_quality,
            "contradiction_level": path.contradiction_level,
        },
    )


def calc_feasibility_now(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.3.4"""
    score = (
        0.35 * path.capability_readiness
        + 0.25 * path.environment_match
        + 0.20 * path.dependency_status
        + 0.20 * path.defense_state
    )
    return DimensionScore(
        name="feasibility_now",
        score=score,
        weight=0.20,
        weighted=score * 0.20,
        subdimensions={
            "capability_readiness": path.capability_readiness,
            "environment_match": path.environment_match,
            "dependency_status": path.dependency_status,
            "defense_state": path.defense_state,
        },
    )


def calc_information_gain(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.4.4"""
    score = (
        0.40 * path.uncertainty_reduction
        + 0.30 * path.capability_discovery
        + 0.30 * path.failure_diagnostic
    )
    return DimensionScore(
        name="information_gain",
        score=score,
        weight=0.15,
        weighted=score * 0.15,
        subdimensions={
            "uncertainty_reduction": path.uncertainty_reduction,
            "capability_discovery": path.capability_discovery,
            "failure_diagnostic": path.failure_diagnostic,
        },
    )


def calc_execution_cost(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.5.4 — 负向维度，总公式中减去。"""
    score = (
        0.30 * path.round_estimate
        + 0.25 * path.resource_intensity
        + 0.25 * path.detection_risk
        + 0.20 * path.state_contamination_risk
    )
    return DimensionScore(
        name="execution_cost",
        score=score,
        weight=0.18,
        weighted=-(score * 0.18),  # 负向
        subdimensions={
            "round_estimate": path.round_estimate,
            "resource_intensity": path.resource_intensity,
            "detection_risk": path.detection_risk,
            "state_contamination_risk": path.state_contamination_risk,
        },
    )


def calc_coverage_gain(path: NormalizedAttackPath) -> DimensionScore:
    """spec v1 §6.6.5 — 支持 not_applicable 归一化。"""
    items: list[tuple[str, float | None, float]] = [
        ("sink_coverage", path.sink_coverage, 0.30),
        ("boundary_coverage", path.boundary_coverage, 0.30),
        ("capability_coverage", path.capability_coverage, 0.25),
        ("technique_coverage", path.technique_coverage, 0.15),
    ]

    active: list[tuple[str, float, float]] = [
        (name, val, w) for name, val, w in items if val is not None
    ]

    if not active:
        score = 0.5  # fallback
        subdims: dict[str, float] = {}
    else:
        total_weight = sum(w for _, _, w in active)
        score = sum(val * (w / total_weight) for _, val, w in active)
        subdims = {name: val for name, val, _ in active}

    return DimensionScore(
        name="coverage_gain",
        score=score,
        weight=0.14,
        weighted=score * 0.14,
        subdimensions=subdims,
    )


def compute_all_dimensions(path: NormalizedAttackPath) -> list[DimensionScore]:
    """计算全部 6 个一级维度。"""
    return [
        calc_impact(path),
        calc_evidence_strength(path),
        calc_feasibility_now(path),
        calc_information_gain(path),
        calc_execution_cost(path),
        calc_coverage_gain(path),
    ]
