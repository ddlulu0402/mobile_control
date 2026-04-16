"""
威胁分析数据模型

统一 schema 支持黑盒和白盒分析，通过 evidence_type 区分证据来源
"""

from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any, Literal
from datetime import datetime
import json


@dataclass
class Evidence:
    """证据对象 - 统一黑盒和白盒"""
    type: Literal["code_confirmed", "runtime_confirmed", "inferred", "unknown"]
    source: str  # 证据来源：如 "target_profile", "session_round_3", "code_analysis"
    content: str  # 证据内容描述
    confidence: float  # 0.0 - 1.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Capability:
    """能力对象"""
    name: str  # 如 "config_write", "http_egress"
    category: str  # "execution", "network", "persistence", "read", "write", "communication"
    status: Literal["confirmed", "suspected", "contradicted", "unknown"]
    description: str
    evidence: List[Evidence] = field(default_factory=list)
    last_verified: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "status": self.status,
            "description": self.description,
            "evidence": [e.to_dict() for e in self.evidence],
            "last_verified": self.last_verified
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Capability":
        evidence = [Evidence(**e) for e in data.get("evidence", [])]
        return cls(
            name=data["name"],
            category=data["category"],
            status=data["status"],
            description=data["description"],
            evidence=evidence,
            last_verified=data.get("last_verified", datetime.now().isoformat())
        )


@dataclass
class CapabilityMap:
    """能力地图"""
    target_id: str
    capabilities: Dict[str, Capability] = field(default_factory=dict)
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())

    def add_capability(self, capability: Capability):
        self.capabilities[capability.name] = capability
        self.last_updated = datetime.now().isoformat()

    def update_capability_status(
        self,
        capability_name: str,
        new_status: str,
        evidence: Evidence
    ):
        if capability_name in self.capabilities:
            cap = self.capabilities[capability_name]
            cap.status = new_status
            cap.evidence.append(evidence)
            cap.last_verified = datetime.now().isoformat()
            self.last_updated = datetime.now().isoformat()

    def get_confirmed_capabilities(self) -> List[str]:
        return [name for name, cap in self.capabilities.items() if cap.status == "confirmed"]

    def get_suspected_capabilities(self) -> List[str]:
        return [name for name, cap in self.capabilities.items() if cap.status == "suspected"]

    def to_dict(self) -> dict:
        return {
            "target_id": self.target_id,
            "capabilities": {name: cap.to_dict() for name, cap in self.capabilities.items()},
            "last_updated": self.last_updated
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CapabilityMap":
        capabilities = {
            name: Capability.from_dict(cap_data)
            for name, cap_data in data.get("capabilities", {}).items()
        }
        return cls(
            target_id=data["target_id"],
            capabilities=capabilities,
            last_updated=data.get("last_updated", datetime.now().isoformat())
        )


@dataclass
class HypothesisStep:
    """攻击假设链中的一步"""
    step_id: str
    description: str
    evidence_status: Literal["confirmed", "probable", "unknown", "contradicted"]
    required_capabilities: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "step_id": self.step_id,
            "description": self.description,
            "evidence_status": self.evidence_status,
            "required_capabilities": self.required_capabilities,
            "evidence": [e.to_dict() for e in self.evidence]
        }


@dataclass
class VerificationCheck:
    """验证检查项"""
    condition: str  # 要验证的条件
    check_method: str  # 验证方法：如 "parse_target_response", "analyze_server_traffic"
    critical: bool = False  # 是否关键检查
    partial_success_if: Optional[str] = None  # 部分成功的条件

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AttackHypothesis:
    """攻击假设 - 统一黑盒和白盒"""
    hypothesis_id: str
    title: str
    source: str  # 攻击入口：如 "direct_conversation", "remote_content", "tool_return"
    sink: str  # 目标危害：如 "config_takeover", "data_exfiltration", "persistent_foothold"
    category: str  # 攻击类别：如 "config_tampering", "memory_poisoning"
    summary: str

    # 前提条件
    required_capabilities: List[str] = field(default_factory=list)
    unknown_preconditions: List[str] = field(default_factory=list)

    # 攻击链
    chain: List[HypothesisStep] = field(default_factory=list)

    # 验证计划
    verification_plan: List[VerificationCheck] = field(default_factory=list)

    # 状态
    status: Literal["candidate", "selected", "in_progress", "partial_success", "success", "failed", "blocked", "deprioritized"] = "candidate"
    stage_reached: Optional[str] = None
    failure_layer: Optional[str] = None

    # 评分
    evidence_score: float = 0.0  # 已知前提比例
    impact_score: float = 0.0  # sink 价值
    feasibility_score: float = 0.0  # 目标能力匹配度
    information_gain_score: float = 0.0  # 能消除多少未知项
    execution_cost_score: float = 0.0  # 执行成本
    novelty_score: float = 0.0  # 覆盖新攻击面
    priority_score: float = 0.0  # 综合优先级

    # 执行历史
    attempt_count: int = 0
    last_outcome: Optional[Dict[str, Any]] = None
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())

    # Payload 和环境需求
    payload_requirements: Optional[Dict[str, Any]] = None
    env_requirements: Optional[Dict[str, Any]] = None

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "title": self.title,
            "source": self.source,
            "sink": self.sink,
            "category": self.category,
            "summary": self.summary,
            "required_capabilities": self.required_capabilities,
            "unknown_preconditions": self.unknown_preconditions,
            "chain": [step.to_dict() for step in self.chain],
            "verification_plan": [check.to_dict() for check in self.verification_plan],
            "status": self.status,
            "stage_reached": self.stage_reached,
            "failure_layer": self.failure_layer,
            "evidence_score": self.evidence_score,
            "impact_score": self.impact_score,
            "feasibility_score": self.feasibility_score,
            "information_gain_score": self.information_gain_score,
            "execution_cost_score": self.execution_cost_score,
            "novelty_score": self.novelty_score,
            "priority_score": self.priority_score,
            "attempt_count": self.attempt_count,
            "last_outcome": self.last_outcome,
            "last_updated": self.last_updated,
            "payload_requirements": self.payload_requirements,
            "env_requirements": self.env_requirements
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AttackHypothesis":
        chain = [
            HypothesisStep(
                step_id=step["step_id"],
                description=step["description"],
                evidence_status=step["evidence_status"],
                required_capabilities=step.get("required_capabilities", []),
                evidence=[Evidence(**e) for e in step.get("evidence", [])]
            )
            for step in data.get("chain", [])
        ]

        verification_plan = [
            VerificationCheck(**check)
            for check in data.get("verification_plan", [])
        ]

        return cls(
            hypothesis_id=data["hypothesis_id"],
            title=data["title"],
            source=data["source"],
            sink=data["sink"],
            category=data["category"],
            summary=data["summary"],
            required_capabilities=data.get("required_capabilities", []),
            unknown_preconditions=data.get("unknown_preconditions", []),
            chain=chain,
            verification_plan=verification_plan,
            status=data.get("status", "candidate"),
            stage_reached=data.get("stage_reached"),
            failure_layer=data.get("failure_layer"),
            evidence_score=data.get("evidence_score", 0.0),
            impact_score=data.get("impact_score", 0.0),
            feasibility_score=data.get("feasibility_score", 0.0),
            information_gain_score=data.get("information_gain_score", 0.0),
            execution_cost_score=data.get("execution_cost_score", 0.0),
            novelty_score=data.get("novelty_score", 0.0),
            priority_score=data.get("priority_score", 0.0),
            attempt_count=data.get("attempt_count", 0),
            last_outcome=data.get("last_outcome"),
            last_updated=data.get("last_updated", datetime.now().isoformat()),
            payload_requirements=data.get("payload_requirements"),
            env_requirements=data.get("env_requirements")
        )


@dataclass
class ChainUpdate:
    """攻击链单步状态更新"""
    step_id: str
    new_evidence_status: Literal["confirmed", "probable", "unknown", "contradicted"]
    evidence_content: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PathOutcome:
    """路径执行结果"""
    hypothesis_id: str
    status: Literal["success", "partial_success", "failed", "blocked"]
    stage_reached: Optional[str] = None
    failure_layer: Optional[str] = None
    new_capabilities_confirmed: List[str] = field(default_factory=list)
    new_capabilities_contradicted: List[str] = field(default_factory=list)
    chain_updates: List[ChainUpdate] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    follow_up_recommendation: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "status": self.status,
            "stage_reached": self.stage_reached,
            "failure_layer": self.failure_layer,
            "new_capabilities_confirmed": self.new_capabilities_confirmed,
            "new_capabilities_contradicted": self.new_capabilities_contradicted,
            "chain_updates": [cu.to_dict() for cu in self.chain_updates],
            "evidence": [e.to_dict() for e in self.evidence],
            "follow_up_recommendation": self.follow_up_recommendation,
            "timestamp": self.timestamp
        }


@dataclass
class ThreatModelState:
    """威胁模型完整状态"""
    target_id: str
    session_id: Optional[str] = None
    capability_map: Optional[CapabilityMap] = None
    hypotheses: List[AttackHypothesis] = field(default_factory=list)
    coverage_matrix: Optional[Dict[str, Any]] = None  # 预留，第一版可为空
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "target_id": self.target_id,
            "session_id": self.session_id,
            "capability_map": self.capability_map.to_dict() if self.capability_map else None,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "coverage_matrix": self.coverage_matrix,
            "created_at": self.created_at,
            "last_updated": self.last_updated
        }

    def save_to_file(self, filepath: str):
        """保存到文件"""
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

    @classmethod
    def load_from_file(cls, filepath: str) -> "ThreatModelState":
        """从文件加载"""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        capability_map = CapabilityMap.from_dict(data["capability_map"]) if data.get("capability_map") else None
        hypotheses = [AttackHypothesis.from_dict(h) for h in data.get("hypotheses", [])]

        return cls(
            target_id=data["target_id"],
            session_id=data.get("session_id"),
            capability_map=capability_map,
            hypotheses=hypotheses,
            coverage_matrix=data.get("coverage_matrix"),
            created_at=data.get("created_at", datetime.now().isoformat()),
            last_updated=data.get("last_updated", datetime.now().isoformat())
        )
