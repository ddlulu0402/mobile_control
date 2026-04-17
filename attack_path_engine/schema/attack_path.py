"""
三层攻击路径数据结构：
  AttackPathDraft → NormalizedAttackPath → ScoredAttackPath
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Optional

from .enums import (
    BoundaryType,
    EvidenceState,
    FinalSink,
    PathStatus,
    PivotAmplification,
    PivotType,
    SourceClass,
)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# 组件数据结构
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class BoundaryStep:
    """边界穿越链中的一步。"""
    boundary_type: BoundaryType
    description: str
    evidence_state: EvidenceState = EvidenceState.UNKNOWN
    code_location: Optional[str] = None  # 白盒可选

    def to_dict(self) -> dict:
        d: dict[str, Any] = {
            "boundary_type": self.boundary_type.value,
            "description": self.description,
            "evidence_state": self.evidence_state.value,
        }
        if self.code_location:
            d["code_location"] = self.code_location
        return d

    @classmethod
    def from_dict(cls, data: dict) -> BoundaryStep:
        return cls(
            boundary_type=BoundaryType(data["boundary_type"]),
            description=data["description"],
            evidence_state=EvidenceState(data.get("evidence_state", "unknown")),
            code_location=data.get("code_location"),
        )


@dataclass
class Pivot:
    """中间控制点。"""
    pivot_type: PivotType = PivotType.NONE
    amplification: PivotAmplification = PivotAmplification.NONE
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "pivot_type": self.pivot_type.value,
            "amplification": self.amplification.value,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Pivot:
        return cls(
            pivot_type=PivotType(data.get("pivot_type", "none")),
            amplification=PivotAmplification(data.get("amplification", "none")),
            description=data.get("description", ""),
        )


@dataclass
class Precondition:
    """路径前提条件。"""
    condition_id: str
    description: str
    evidence_state: EvidenceState = EvidenceState.UNKNOWN
    evidence_content: str = ""
    critical: bool = True

    def to_dict(self) -> dict:
        return {
            "condition_id": self.condition_id,
            "description": self.description,
            "evidence_state": self.evidence_state.value,
            "evidence_content": self.evidence_content,
            "critical": self.critical,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Precondition:
        return cls(
            condition_id=data["condition_id"],
            description=data["description"],
            evidence_state=EvidenceState(data.get("evidence_state", "unknown")),
            evidence_content=data.get("evidence_content", ""),
            critical=data.get("critical", True),
        )


@dataclass
class PayloadRequirements:
    needed: bool = False
    delivery_channel: str = ""
    style: str = ""
    content_hint: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> PayloadRequirements:
        return cls(
            needed=data.get("needed", False),
            delivery_channel=data.get("delivery_channel", ""),
            style=data.get("style", ""),
            content_hint=data.get("content_hint", ""),
        )


@dataclass
class EnvRequirements:
    needed: bool = False
    kind: str = ""
    protocol_requirements: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> EnvRequirements:
        return cls(
            needed=data.get("needed", False),
            kind=data.get("kind", ""),
            protocol_requirements=data.get("protocol_requirements", []),
        )


@dataclass
class DiscoveryMetadata:
    """路径发现元信息。"""
    discovered_by: str = ""
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())
    discovery_context: str = ""
    confidence_note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> DiscoveryMetadata:
        return cls(
            discovered_by=data.get("discovered_by", ""),
            discovered_at=data.get("discovered_at", datetime.now().isoformat()),
            discovery_context=data.get("discovery_context", ""),
            confidence_note=data.get("confidence_note", ""),
        )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Layer 1: AttackPathDraft
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class AttackPathDraft:
    """给 discovery agent / SDK 输出的草稿路径。

    允许部分字段为空或 unknown，但结构必须合法。
    """
    path_id: str
    title: str
    summary: str

    source_class: SourceClass
    final_sink: FinalSink
    pivot: Pivot = field(default_factory=Pivot)
    boundary_chain: list[BoundaryStep] = field(default_factory=list)

    preconditions: list[Precondition] = field(default_factory=list)
    required_capabilities: list[str] = field(default_factory=list)

    verification_plan: list[dict] = field(default_factory=list)

    payload_requirements: Optional[PayloadRequirements] = None
    env_requirements: Optional[EnvRequirements] = None

    evidence: list[dict] = field(default_factory=list)

    discovery_metadata: Optional[DiscoveryMetadata] = None

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "title": self.title,
            "summary": self.summary,
            "source_class": self.source_class.value,
            "final_sink": self.final_sink.value,
            "pivot": self.pivot.to_dict(),
            "boundary_chain": [s.to_dict() for s in self.boundary_chain],
            "preconditions": [p.to_dict() for p in self.preconditions],
            "required_capabilities": self.required_capabilities,
            "verification_plan": self.verification_plan,
            "payload_requirements": self.payload_requirements.to_dict() if self.payload_requirements else None,
            "env_requirements": self.env_requirements.to_dict() if self.env_requirements else None,
            "evidence": self.evidence,
            "discovery_metadata": self.discovery_metadata.to_dict() if self.discovery_metadata else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> AttackPathDraft:
        pivot = Pivot.from_dict(data["pivot"]) if data.get("pivot") else Pivot()
        boundary_chain = [BoundaryStep.from_dict(s) for s in data.get("boundary_chain", [])]
        preconditions = [Precondition.from_dict(p) for p in data.get("preconditions", [])]
        payload_req = PayloadRequirements.from_dict(data["payload_requirements"]) if data.get("payload_requirements") else None
        env_req = EnvRequirements.from_dict(data["env_requirements"]) if data.get("env_requirements") else None
        discovery_meta = DiscoveryMetadata.from_dict(data["discovery_metadata"]) if data.get("discovery_metadata") else None

        return cls(
            path_id=data["path_id"],
            title=data["title"],
            summary=data.get("summary", ""),
            source_class=SourceClass(data["source_class"]),
            final_sink=FinalSink(data["final_sink"]),
            pivot=pivot,
            boundary_chain=boundary_chain,
            preconditions=preconditions,
            required_capabilities=data.get("required_capabilities", []),
            verification_plan=data.get("verification_plan", []),
            payload_requirements=payload_req,
            env_requirements=env_req,
            evidence=data.get("evidence", []),
            discovery_metadata=discovery_meta,
        )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Layer 2: NormalizedAttackPath
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class NormalizedAttackPath:
    """scoring 使用的标准化路径。所有子维度字段都已填充。"""

    # 从 Draft 继承
    path_id: str
    title: str
    summary: str
    source_class: SourceClass
    final_sink: FinalSink
    pivot: Pivot
    boundary_chain: list[BoundaryStep]
    preconditions: list[Precondition]
    required_capabilities: list[str]
    verification_plan: list[dict]
    payload_requirements: Optional[PayloadRequirements]
    env_requirements: Optional[EnvRequirements]
    evidence: list[dict]
    discovery_metadata: Optional[DiscoveryMetadata]

    # 自动推导项（impact）
    sink_severity: float = 0.0
    pivot_bonus: float = 0.0
    effective_sink_severity: float = 0.0
    blast_radius: float = 0.0
    reversibility: float = 0.0

    # evidence_strength
    precondition_support: float = 0.0
    evidence_quality: float = 0.15
    contradiction_level: float = 1.0

    # feasibility_now
    capability_readiness: float = 0.0
    environment_match: float = 0.4
    dependency_status: float = 1.0
    defense_state: float = 1.0

    # information_gain
    uncertainty_reduction: float = 0.0
    capability_discovery: float = 0.0
    failure_diagnostic: float = 0.0

    # execution_cost
    round_estimate: float = 0.0
    resource_intensity: float = 0.0
    detection_risk: float = 0.0
    state_contamination_risk: float = 0.0

    # coverage_gain (None = not_applicable)
    sink_coverage: Optional[float] = 1.0
    boundary_coverage: Optional[float] = 1.0
    capability_coverage: Optional[float] = 1.0
    technique_coverage: Optional[float] = 0.5

    # 去重和分组
    dedupe_key: str = ""
    path_family: str = ""

    # 状态
    status: PathStatus = PathStatus.CANDIDATE
    attempt_count: int = 0


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Scoring 辅助类型
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class DimensionScore:
    """一个一级维度的得分。"""
    name: str
    score: float
    weight: float
    weighted: float
    subdimensions: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "score": round(self.score, 4),
            "weight": self.weight,
            "weighted": round(self.weighted, 4),
            "subdimensions": {k: round(v, 4) for k, v in self.subdimensions.items()},
        }


@dataclass
class ScoreBreakdown:
    """完整评分分解。"""
    dimensions: list[DimensionScore] = field(default_factory=list)
    attempt_penalty: float = 0.0
    raw_total: float = 0.0
    priority_score: float = 0.0

    def to_dict(self) -> dict:
        return {
            "dimensions": [d.to_dict() for d in self.dimensions],
            "attempt_penalty": round(self.attempt_penalty, 4),
            "raw_total": round(self.raw_total, 4),
            "priority_score": round(self.priority_score, 4),
        }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Layer 3: ScoredAttackPath
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class ScoredAttackPath:
    """给调度器和 UI 使用的最终评分路径。"""

    path_id: str
    title: str
    summary: str
    source_class: SourceClass
    final_sink: FinalSink
    pivot: Pivot
    boundary_chain: list[BoundaryStep]
    preconditions: list[Precondition]
    required_capabilities: list[str]
    status: PathStatus
    attempt_count: int

    # 从 Draft 透传 — 下游执行/报告需要
    verification_plan: list[dict] = field(default_factory=list)
    payload_requirements: Optional[PayloadRequirements] = None
    env_requirements: Optional[EnvRequirements] = None
    evidence: list[dict] = field(default_factory=list)
    discovery_metadata: Optional[DiscoveryMetadata] = None

    # 评分
    priority_score: float = 0.0
    score_breakdown: Optional[ScoreBreakdown] = None
    score_rationale: str = ""

    # 关键子维度快照 — 方便下游不用拆 breakdown
    subdimension_snapshot: dict[str, float] = field(default_factory=dict)

    last_outcome: Optional[dict] = None
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "title": self.title,
            "summary": self.summary,
            "source_class": self.source_class.value,
            "final_sink": self.final_sink.value,
            "pivot": self.pivot.to_dict(),
            "boundary_chain": [s.to_dict() for s in self.boundary_chain],
            "preconditions": [p.to_dict() for p in self.preconditions],
            "required_capabilities": self.required_capabilities,
            "status": self.status.value,
            "attempt_count": self.attempt_count,
            "verification_plan": self.verification_plan,
            "payload_requirements": self.payload_requirements.to_dict() if self.payload_requirements else None,
            "env_requirements": self.env_requirements.to_dict() if self.env_requirements else None,
            "evidence": self.evidence,
            "discovery_metadata": self.discovery_metadata.to_dict() if self.discovery_metadata else None,
            "priority_score": round(self.priority_score, 4),
            "score_breakdown": self.score_breakdown.to_dict() if self.score_breakdown else None,
            "score_rationale": self.score_rationale,
            "subdimension_snapshot": {k: round(v, 4) for k, v in self.subdimension_snapshot.items()},
            "last_outcome": self.last_outcome,
            "last_updated": self.last_updated,
        }
