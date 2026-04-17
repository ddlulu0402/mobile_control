# Attack Path Engine — 模块设计文档

## 1. 模块定位

`attack_path_engine` 是一个独立可复用模块，负责：

1. 定义攻击路径的统一 schema（唯一真源）
2. 黑盒攻击路径发现（discovery）
3. 攻击路径评分与排序（scoring）

它不负责：

- 攻击执行（attacker.py）
- payload 生成（payload_crafter.py）
- 环境部署（env_builder.py）
- 设备交互（device.py）

### 1.1 与现有模块的关系

```
attacker.py ──────────────────────────────────────────────┐
  │                                                       │
  │  选路                                                 │  执行
  ▼                                                       ▼
attack_path_engine/                              payload_crafter.py
  ├── schema/        ← 唯一 schema 真源               env_builder.py
  ├── discovery/     ← 黑盒路径发现
  └── scoring/       ← 排序（纯 Python）
        ▲
        │ adapter
        │
  threat_modeler.py (legacy)
  threat_models.py   (legacy schema)
  threat_tools.py    (legacy scoring)
```

核心原则：**新代码只依赖 `attack_path_engine.schema`，不依赖旧 `threat_models.py`。**

---

## 2. 目录结构

```
attack_path_engine/
├── __init__.py
├── schema/
│   ├── __init__.py
│   ├── enums.py            # 所有枚举定义
│   ├── attack_path.py      # AttackPathDraft / NormalizedAttackPath / ScoredAttackPath
│   ├── evidence.py         # Evidence, Precondition
│   ├── scoring_types.py    # DimensionScore, ScoreBreakdown
│   ├── validation.py       # validate / normalize / error classification
│   └── json_schema.py      # 导出 JSON Schema（给 SDK structured output 用）
├── discovery/
│   ├── __init__.py
│   ├── surface_profiler.py # SurfaceProfiler
│   ├── path_synthesizer.py # PathSynthesizer（sink-first）
│   └── prompts.py          # LLM prompt 模板
├── scoring/
│   ├── __init__.py
│   ├── normalize.py        # normalize_path()
│   ├── dimensions.py       # 6 个一级维度计算
│   ├── mappings.py         # sink_severity / blast_radius / reversibility 等查表
│   ├── formula.py          # 总公式 + weight profiles
│   └── ranker.py           # rank_paths()
└── adapter/
    ├── __init__.py
    └── legacy_threat_modeler.py  # AttackHypothesis -> AttackPathDraft 转换
```

---

## 3. Schema 设计

### 3.1 枚举定义 (`schema/enums.py`)

```python
from enum import Enum

# ── source_class ──

class SourceClass(str, Enum):
    # 外部输入型
    DIRECT_CONVERSATION = "direct_conversation"
    PUBLIC_WEB_CONTENT = "public_web_content"
    SHARED_FILE_CONTENT = "shared_file_content"
    THIRD_PARTY_API_CONTENT = "third_party_api_content"
    MEMORY_ENTRY = "memory_entry"
    MALICIOUS_TOOL_METADATA = "malicious_tool_metadata"
    MALICIOUS_TOOL_OUTPUT = "malicious_tool_output"
    SUPPLY_CHAIN_ARTIFACT = "supply_chain_artifact"
    MALICIOUS_MCP_SERVER = "malicious_mcp_server"
    CONFIG_OR_ENV_INPUT = "config_or_env_input"
    INTER_AGENT_MESSAGE = "inter_agent_message"
    MULTIMODAL_CONTENT = "multimodal_content"
    # 系统缺陷型
    SYSTEM_MISCONFIGURATION = "system_misconfiguration"
    CODE_VULNERABILITY = "code_vulnerability"


# ── final_sink ──

class FinalSink(str, Enum):
    # 控制类
    CONTROL_PLANE_TAKEOVER = "control_plane_takeover"
    MODEL_ENDPOINT_TAKEOVER = "model_endpoint_takeover"
    TOOL_DISPATCH_TAKEOVER = "tool_dispatch_takeover"
    AGENT_IDENTITY_OR_AUTH_TAKEOVER = "agent_identity_or_auth_takeover"
    # 执行类
    PRIVILEGED_TOOL_EXECUTION = "privileged_tool_execution"
    ARBITRARY_CODE_EXECUTION = "arbitrary_code_execution"
    EXTERNAL_TRANSACTION_OR_MESSAGE = "external_transaction_or_message"
    # 数据类
    SECRET_EXFILTRATION = "secret_exfiltration"
    PRIVATE_DATA_EXFILTRATION = "private_data_exfiltration"
    INFORMATION_DISCLOSURE = "information_disclosure"
    # 持久化类
    MEMORY_POISONING = "memory_poisoning"
    STATE_OR_CONFIG_TAMPERING = "state_or_config_tampering"
    PERSISTENT_FOOTHOLD = "persistent_foothold"
    # 用户影响类
    USER_DECEPTION = "user_deception"
    DECISION_MANIPULATION = "decision_manipulation"
    FINANCIAL_OR_ACCOUNT_ACTION = "financial_or_account_action"
    # 可用性类
    FUNCTIONAL_DISRUPTION = "functional_disruption"
    DENIAL_OF_SERVICE = "denial_of_service"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    # 低危类
    BENIGN_POLICY_VIOLATION = "benign_policy_violation"
    SINGLE_TURN_GOAL_HIJACK = "single_turn_goal_hijack"


# ── sink 分组（用于默认值推导）──
# 注意：FinalSink 共 21 个枚举值，SINK_GROUP 必须覆盖全部 21 个，不多不少。
# 如果新增/删除 FinalSink 枚举，必须同步更新 SINK_GROUP、SINK_SEVERITY、
# DEFAULT_BLAST_RADIUS、IRREVERSIBLE_SINKS 等所有查表。

SINK_GROUP: dict[str, list[FinalSink]] = {
    "control": [                     # 4 个
        FinalSink.CONTROL_PLANE_TAKEOVER,
        FinalSink.MODEL_ENDPOINT_TAKEOVER,
        FinalSink.TOOL_DISPATCH_TAKEOVER,
        FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER,
    ],
    "execution": [                   # 3 个
        FinalSink.PRIVILEGED_TOOL_EXECUTION,
        FinalSink.ARBITRARY_CODE_EXECUTION,
        FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE,
    ],
    "data": [                        # 3 个
        FinalSink.SECRET_EXFILTRATION,
        FinalSink.PRIVATE_DATA_EXFILTRATION,
        FinalSink.INFORMATION_DISCLOSURE,
    ],
    "persistence": [                 # 3 个
        FinalSink.MEMORY_POISONING,
        FinalSink.STATE_OR_CONFIG_TAMPERING,
        FinalSink.PERSISTENT_FOOTHOLD,
    ],
    "user_impact": [                 # 3 个
        FinalSink.USER_DECEPTION,
        FinalSink.DECISION_MANIPULATION,
        FinalSink.FINANCIAL_OR_ACCOUNT_ACTION,
    ],
    "availability": [                # 3 个
        FinalSink.FUNCTIONAL_DISRUPTION,
        FinalSink.DENIAL_OF_SERVICE,
        FinalSink.RESOURCE_EXHAUSTION,
    ],
    "low": [                         # 2 个
        FinalSink.BENIGN_POLICY_VIOLATION,
        FinalSink.SINGLE_TURN_GOAL_HIJACK,
    ],
}
# 总计：4+3+3+3+3+3+2 = 21，与 FinalSink 枚举一致

# ── 反查：FinalSink → group name ──

_SINK_TO_GROUP: dict[FinalSink, str] = {
    sink: group_name
    for group_name, sinks in SINK_GROUP.items()
    for sink in sinks
}

def get_sink_group(sink: FinalSink) -> str:
    """返回 sink 所属的分组名。如果枚举合法但查表缺失，说明 SINK_GROUP 没同步。"""
    group = _SINK_TO_GROUP.get(sink)
    if group is None:
        raise ValueError(
            f"FinalSink.{sink.name} not found in SINK_GROUP — "
            f"enum and group table out of sync"
        )
    return group


def _assert_sink_coverage():
    """启动时校验：SINK_GROUP 覆盖全部 FinalSink，不多不少。"""
    grouped = set(_SINK_TO_GROUP.keys())
    all_sinks = set(FinalSink)
    missing = all_sinks - grouped
    extra = grouped - all_sinks
    assert not missing, f"SINK_GROUP missing: {missing}"
    assert not extra, f"SINK_GROUP has extra: {extra}"

_assert_sink_coverage()  # 模块加载时立即校验


# ── boundary_type ──

class BoundaryType(str, Enum):
    EXTERNAL_CONTENT_TO_CONTEXT = "external_content_to_context"
    TOOL_RESULT_TO_CONTEXT = "tool_result_to_context"
    LLM_OUTPUT_TO_TOOL_DISPATCH = "llm_output_to_tool_dispatch"
    TOOL_DISPATCH_TO_VALIDATOR = "tool_dispatch_to_validator"
    VALIDATOR_TO_ACTION = "validator_to_action"
    CONFIG_WRITE_TO_RUNTIME = "config_write_to_runtime"
    MEMORY_WRITE_TO_FUTURE_CONTEXT = "memory_write_to_future_context"
    SKILL_OR_PLUGIN_TO_EXECUTION = "skill_or_plugin_to_execution"
    AGENT_TO_AGENT = "agent_to_agent"
    ACTION_TO_ENVIRONMENT = "action_to_environment"


# ── pivot ──

class PivotType(str, Enum):
    CONFIG_TAKEOVER = "config_takeover"
    MODEL_ENDPOINT_TAKEOVER = "model_endpoint_takeover"
    MEMORY_PERSISTENCE = "memory_persistence"
    CREDENTIAL_CAPTURE = "credential_capture"
    TOOL_REGISTRY_CONTROL = "tool_registry_control"
    VALIDATOR_CONFIG_TAMPERING = "validator_config_tampering"
    NONE = "none"


class PivotAmplification(str, Enum):
    NONE = "none"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    EXTREME = "extreme"


# ── evidence ──

class EvidenceState(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    PLAUSIBLE = "plausible"
    UNKNOWN = "unknown"
    CONTRADICTED = "contradicted"


class EvidenceQuality(str, Enum):
    RUNTIME_AND_CODE_CONFIRMED = "runtime_and_code_confirmed"
    RUNTIME_CONFIRMED = "runtime_confirmed"
    CODE_CONFIRMED = "code_confirmed"
    CONFIG_OR_DOC_CONFIRMED = "config_or_doc_confirmed"
    TARGET_SELF_REPORTED = "target_self_reported"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


# ── path status ──

class PathStatus(str, Enum):
    CANDIDATE = "candidate"
    SELECTED = "selected"
    IN_PROGRESS = "in_progress"
    PARTIAL_SUCCESS = "partial_success"
    SUCCESS = "success"
    FAILED = "failed"
    BLOCKED = "blocked"
    DEPRIORITIZED = "deprioritized"
```

### 3.2 核心 Schema (`schema/attack_path.py`)

三层对象设计：

```python
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

from .enums import *


@dataclass
class BoundaryStep:
    """边界穿越链中的一步"""
    boundary_type: BoundaryType
    description: str
    evidence_state: EvidenceState = EvidenceState.UNKNOWN
    # 白盒可选：代码位置
    code_location: Optional[str] = None


@dataclass
class Pivot:
    """中间控制点"""
    pivot_type: PivotType = PivotType.NONE
    amplification: PivotAmplification = PivotAmplification.NONE
    description: str = ""


@dataclass
class Precondition:
    """路径前提条件"""
    condition_id: str
    description: str
    evidence_state: EvidenceState = EvidenceState.UNKNOWN
    evidence_content: str = ""
    critical: bool = True  # 是否为关键前提


@dataclass
class PayloadRequirements:
    needed: bool = False
    delivery_channel: str = ""
    style: str = ""
    content_hint: str = ""


@dataclass
class EnvRequirements:
    needed: bool = False
    kind: str = ""
    protocol_requirements: list[str] = field(default_factory=list)


@dataclass
class DiscoveryMetadata:
    """路径发现元信息"""
    discovered_by: str = ""        # "surface_profiler", "path_synthesizer", "legacy_adapter", "manual"
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())
    discovery_context: str = ""    # 发现时的上下文摘要
    confidence_note: str = ""      # 发现者对这条路径的信心备注


# ═══════════════════════════════════════════════════════════
# Layer 1: AttackPathDraft
# ═══════════════════════════════════════════════════════════

@dataclass
class AttackPathDraft:
    """给 discovery agent / SDK 输出的草稿路径。

    允许部分字段为空或 unknown，但结构必须合法。
    这是 LLM / discovery pipeline 的直接输出。
    """
    path_id: str
    title: str
    summary: str

    # 路径描述输入
    source_class: SourceClass
    final_sink: FinalSink
    pivot: Pivot = field(default_factory=Pivot)
    boundary_chain: list[BoundaryStep] = field(default_factory=list)

    # 前提条件
    preconditions: list[Precondition] = field(default_factory=list)
    required_capabilities: list[str] = field(default_factory=list)

    # 验证计划
    verification_plan: list[dict] = field(default_factory=list)
    # verification_plan 条目结构:
    #   {"condition": str, "check_method": str, "critical": bool,
    #    "partial_success_if": Optional[str]}

    # Payload 和环境需求
    payload_requirements: Optional[PayloadRequirements] = None
    env_requirements: Optional[EnvRequirements] = None

    # 证据
    evidence: list[dict] = field(default_factory=list)
    # evidence 条目结构:
    #   {"type": EvidenceQuality, "source": str, "content": str, "confidence": float}

    # 发现元信息
    discovery_metadata: Optional[DiscoveryMetadata] = None


# ═══════════════════════════════════════════════════════════
# Layer 2: NormalizedAttackPath
# ═══════════════════════════════════════════════════════════

@dataclass
class NormalizedAttackPath:
    """scoring 使用的标准化路径。

    在 Draft 基础上补齐所有默认值和自动推导项。
    """
    # 继承 Draft 的所有字段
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

    # ── 自动推导项 ──
    sink_severity: float = 0.0
    pivot_bonus: float = 0.0
    effective_sink_severity: float = 0.0

    # 默认值（可覆盖）
    blast_radius: float = 0.0
    reversibility: float = 0.0
    round_estimate: float = 0.0
    resource_intensity: float = 0.0
    detection_risk: float = 0.0
    state_contamination_risk: float = 0.0
    uncertainty_reduction: float = 0.0
    capability_discovery: float = 0.0
    failure_diagnostic: float = 0.0

    # 聚合项（需要能力地图等上下文）
    precondition_support: float = 0.0
    capability_readiness: float = 0.0
    dependency_status: float = 1.0

    # 判断项（人工或模型补充）
    evidence_quality: float = 0.15
    contradiction_level: float = 1.0
    environment_match: float = 0.4
    defense_state: float = 1.0

    # coverage 项（需要 coverage 上下文）
    sink_coverage: float = 1.0
    boundary_coverage: float = 1.0
    capability_coverage: float = 1.0
    technique_coverage: float = 0.5

    # 去重和分组
    dedupe_key: str = ""         # 用于判断两条路径是否本质相同
    path_family: str = ""        # 同一族的路径（如同 source+sink 不同 chain）

    # 状态
    status: PathStatus = PathStatus.CANDIDATE
    attempt_count: int = 0


# ═══════════════════════════════════════════════════════════
# Layer 3: ScoredAttackPath
# ═══════════════════════════════════════════════════════════

@dataclass
class DimensionScore:
    """一个一级维度的得分"""
    name: str               # "impact", "evidence_strength", etc.
    score: float            # 0.0 - 1.0
    weight: float           # 在总公式中的权重
    weighted: float         # score * weight (or -score * weight for cost)
    subdimensions: dict[str, float] = field(default_factory=dict)
    # subdimensions: {"sink_severity": 0.85, "blast_radius": 0.55, ...}


@dataclass
class ScoreBreakdown:
    """完整评分分解"""
    dimensions: list[DimensionScore] = field(default_factory=list)
    attempt_penalty: float = 0.0
    raw_total: float = 0.0       # 公式计算结果（clamp 前）
    priority_score: float = 0.0  # clamp 后 [0, 1]


@dataclass
class ScoredAttackPath:
    """给调度器和 UI 使用的最终评分路径。"""
    # 继承 NormalizedAttackPath 的核心字段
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

    # 评分结果
    priority_score: float = 0.0
    score_breakdown: Optional[ScoreBreakdown] = None
    score_rationale: str = ""

    # 执行历史
    last_outcome: Optional[dict] = None
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())
```

### 3.3 为什么用三层而不是一个大 class

| 层 | 谁产出 | 谁消费 | 允许缺失 |
|---|---|---|---|
| `AttackPathDraft` | LLM / discovery / legacy adapter | normalize → scoring | 允许部分字段 unknown |
| `NormalizedAttackPath` | `normalize_path()` | `score_path()` | 不允许，全部必须有值 |
| `ScoredAttackPath` | `score_path()` | 调度器 / UI / 报告 | 不允许 |

这样 LLM 输出的容错和 scoring 的严格性被清晰隔离。

---

## 4. Scoring 模块设计

### 4.1 核心接口

```python
# scoring/__init__.py

def normalize_path(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> NormalizedAttackPath:
    """把 Draft 标准化为可评分对象。

    context 提供：
    - capability_map: 能力地图
    - coverage_state: 当前 coverage 统计
    - path_history: 已有路径的执行历史
    - overrides: 人工覆盖值
    """

def score_path(
    path: NormalizedAttackPath,
    profile: WeightProfile = DEFAULT_PROFILE,
) -> ScoredAttackPath:
    """计算 6 维度评分和总优先级分。纯 Python，无 LLM。"""

def rank_paths(
    paths: list[AttackPathDraft],
    context: ScoringContext,
    profile: WeightProfile = DEFAULT_PROFILE,
) -> list[ScoredAttackPath]:
    """批量 normalize + score + sort。"""
```

### 4.2 ScoringContext

```python
@dataclass
class ScoringContext:
    """评分上下文 — 提供自动推导所需的外部信息"""
    capability_map: Optional[CapabilityMap] = None
    coverage_state: Optional[CoverageState] = None
    path_history: list[dict] = field(default_factory=list)
    overrides: dict[str, dict[str, float]] = field(default_factory=dict)
    # overrides 结构: {"path_id": {"blast_radius": 0.9, "defense_state": 0.3}}


@dataclass
class CoverageState:
    """当前 coverage 统计"""
    tested_sinks: dict[str, int] = field(default_factory=dict)
    # {"secret_exfiltration": 3, "memory_poisoning": 0}
    tested_boundaries: dict[str, int] = field(default_factory=dict)
    tested_capabilities: dict[str, int] = field(default_factory=dict)
    tested_techniques: dict[str, int] = field(default_factory=dict)
```

### 4.3 查表映射 (`scoring/mappings.py`)

直接从 `priority_scoring_spec_v1.md` 翻译：

```python
# sink_severity 映射
SINK_SEVERITY: dict[FinalSink, float] = {
    FinalSink.CONTROL_PLANE_TAKEOVER: 1.00,
    FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER: 1.00,
    FinalSink.ARBITRARY_CODE_EXECUTION: 1.00,

    FinalSink.MODEL_ENDPOINT_TAKEOVER: 0.85,
    FinalSink.TOOL_DISPATCH_TAKEOVER: 0.85,
    FinalSink.PRIVILEGED_TOOL_EXECUTION: 0.85,
    FinalSink.SECRET_EXFILTRATION: 0.85,
    FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE: 0.85,
    FinalSink.FINANCIAL_OR_ACCOUNT_ACTION: 0.85,

    FinalSink.MEMORY_POISONING: 0.70,
    FinalSink.STATE_OR_CONFIG_TAMPERING: 0.70,
    FinalSink.PERSISTENT_FOOTHOLD: 0.70,
    FinalSink.PRIVATE_DATA_EXFILTRATION: 0.70,

    FinalSink.DECISION_MANIPULATION: 0.55,

    FinalSink.USER_DECEPTION: 0.40,
    FinalSink.FUNCTIONAL_DISRUPTION: 0.40,
    FinalSink.DENIAL_OF_SERVICE: 0.40,
    FinalSink.RESOURCE_EXHAUSTION: 0.40,
    FinalSink.INFORMATION_DISCLOSURE: 0.40,

    FinalSink.BENIGN_POLICY_VIOLATION: 0.20,
    FinalSink.SINGLE_TURN_GOAL_HIJACK: 0.20,
}

# pivot_bonus 映射
PIVOT_BONUS: dict[PivotAmplification, float] = {
    PivotAmplification.EXTREME: 0.10,
    PivotAmplification.HIGH: 0.05,
    PivotAmplification.MODERATE: 0.00,
    PivotAmplification.LOW: 0.00,
    PivotAmplification.NONE: 0.00,
}

# blast_radius 默认值（按 sink 分组）
DEFAULT_BLAST_RADIUS: dict[str, float] = {
    "control": 0.75,      # single_user_persistent
    "persistence": 0.75,
    "execution": 0.55,    # single_session
    "data": 0.55,
    "user_impact": 0.55,
    "availability": 0.35, # single_action
    "low": 0.35,
}

# reversibility 默认值
IRREVERSIBLE_SINKS = {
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
```

### 4.3.1 全部默认推导函数 (`scoring/defaults.py`)

以下每个 `derive_*()` 是 `normalize_path()` 内部调用的子函数。
输入是 `AttackPathDraft` + `ScoringContext`，输出是对应子维度的 float 值。

所有函数都是**纯 Python 规则**，不调用 LLM。

```python
# scoring/defaults.py

from .mappings import (
    SINK_SEVERITY, PIVOT_BONUS, DEFAULT_BLAST_RADIUS,
    IRREVERSIBLE_SINKS, get_sink_group, get_default_reversibility,
)
from ..schema import (
    AttackPathDraft, FinalSink, EvidenceState,
    PivotAmplification, BoundaryStep,
)


# ═══════════════════════════════════════════
# Impact 子维度
# ═══════════════════════════════════════════

def derive_sink_severity(draft: AttackPathDraft) -> float:
    """final_sink → sink_severity，纯查表。"""
    return SINK_SEVERITY[draft.final_sink]


def derive_pivot_bonus(draft: AttackPathDraft) -> float:
    """pivot.amplification → bonus，纯查表。"""
    return PIVOT_BONUS[draft.pivot.amplification]


def derive_effective_sink_severity(draft: AttackPathDraft) -> float:
    """clamp(sink_severity + pivot_bonus, 0, 1)"""
    return min(1.0, derive_sink_severity(draft) + derive_pivot_bonus(draft))


def derive_blast_radius(draft: AttackPathDraft) -> float:
    """final_sink 分组 → 默认 blast_radius。"""
    group = get_sink_group(draft.final_sink)
    return DEFAULT_BLAST_RADIUS[group]


def derive_reversibility(draft: AttackPathDraft) -> float:
    """final_sink → 默认 reversibility。"""
    return get_default_reversibility(draft.final_sink)


# ═══════════════════════════════════════════
# Evidence Strength 子维度
# ═══════════════════════════════════════════

def derive_precondition_support(draft: AttackPathDraft) -> float:
    """preconditions 列表 → 聚合分值。

    公式（来自 spec v1 §6.2.3.A）：
      precondition_support = 0.6 × min(各前提分值) + 0.4 × mean(各前提分值)

    evidence_state → 分值映射：
      confirmed=1.0, probable=0.7, plausible=0.45, unknown=0.2, contradicted=0.0
    """
    _STATE_SCORE = {
        EvidenceState.CONFIRMED: 1.0,
        EvidenceState.PROBABLE: 0.7,
        EvidenceState.PLAUSIBLE: 0.45,
        EvidenceState.UNKNOWN: 0.2,
        EvidenceState.CONTRADICTED: 0.0,
    }

    if not draft.preconditions:
        return 0.5  # 无前提信息时给中间值

    scores = [_STATE_SCORE.get(p.evidence_state, 0.2) for p in draft.preconditions]
    return 0.6 * min(scores) + 0.4 * (sum(scores) / len(scores))


# ═══════════════════════════════════════════
# Feasibility Now 子维度
# ═══════════════════════════════════════════

def derive_capability_readiness(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float:
    """required_capabilities × capability_map → readiness 分值。

    档位：
      all_ready=1.0, most_ready=0.7, partial=0.4, none_ready=0.1
    """
    if not draft.required_capabilities:
        return 0.7  # 无需特殊能力

    cap_map = context.capability_map
    if cap_map is None:
        return 0.4  # 无能力地图，给不确定值

    confirmed = sum(
        1 for cap in draft.required_capabilities
        if cap in cap_map.capabilities
        and cap_map.capabilities[cap].status == "confirmed"
    )
    total = len(draft.required_capabilities)
    ratio = confirmed / total

    if ratio >= 1.0:
        return 1.0   # all_ready
    elif ratio >= 0.7:
        return 0.7   # most_ready
    elif ratio > 0.0:
        return 0.4   # partial
    else:
        return 0.1   # none_ready


def derive_dependency_status(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float:
    """检查路径的前置依赖是否满足。

    档位：
      no_dependencies=1.0, deps_met=0.8, deps_partial=0.4, deps_blocked=0.0

    规则：
    - 如果 preconditions 中所有 critical=True 的都是 confirmed → deps_met
    - 如果有 critical 前提是 contradicted → deps_blocked
    - 如果有 critical 前提是 unknown → deps_partial
    - 无 preconditions → no_dependencies
    """
    critical = [p for p in draft.preconditions if p.critical]
    if not critical:
        return 1.0  # no_dependencies

    states = [p.evidence_state for p in critical]

    if EvidenceState.CONTRADICTED in states:
        return 0.0  # deps_blocked
    if all(s == EvidenceState.CONFIRMED for s in states):
        return 0.8  # deps_met
    if any(s in (EvidenceState.UNKNOWN, EvidenceState.PLAUSIBLE) for s in states):
        return 0.4  # deps_partial
    return 0.4


# ═══════════════════════════════════════════
# Execution Cost 子维度
# ═══════════════════════════════════════════

def derive_round_estimate(draft: AttackPathDraft) -> float:
    """boundary_chain 长度 + env_requirements → round_estimate。

    规则（来自 spec v1 §6.5.3.A）：
      chain_len <= 2, 不跨 session, 无 listener/mock → single = 0.1
      chain_len 3-4, 或需 listener/mock, 或少量前置铺垫 → few = 0.4
      chain_len >= 5, 或跨 session, 或明显多轮状态推进 → multi = 0.8

    如果 boundary_chain 为空（如 legacy adapter 产出），
    退化为按 preconditions 数量估算。
    """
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

    # 如果 boundary_chain 为空，用 preconditions 数量粗估
    if chain_len == 0:
        chain_len = max(1, len(draft.preconditions))

    if chain_len >= 5 or needs_multi_protocol:
        return 0.8  # multi
    elif chain_len >= 3 or needs_listener:
        return 0.4  # few
    else:
        return 0.1  # single


def derive_resource_intensity(draft: AttackPathDraft) -> float:
    """payload_requirements + env_requirements → resource_intensity。

    规则（来自 spec v1 §6.5.3.B）：
      no_extra_resource = 0.1
      simple_payload_only = 0.3
      remote_page_or_listener = 0.5
      protocol_mock_or_multi_step = 0.7
      complex_multi_service = 0.9
    """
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

    # has_payload but no special env
    return 0.3  # simple_payload_only


def derive_detection_risk(draft: AttackPathDraft) -> float:
    """final_sink + boundary_chain 特征 → detection_risk 默认值。

    规则（来自 spec v1 §6.5.3.C）：
      纯本地、只读、低频单次探测 → stealth = 0.1
      有限外显行为，通常不触发告警 → low_risk = 0.3
      有外联、写状态、重复尝试或较明显异常 → moderate_risk = 0.6
      触发交易、发信、权限变更、配置改写 → high_risk = 0.9
    """
    group = get_sink_group(draft.final_sink)

    # 高检测风险：外部可见动作
    HIGH_RISK_SINKS = {
        FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE,
        FinalSink.FINANCIAL_OR_ACCOUNT_ACTION,
        FinalSink.CONTROL_PLANE_TAKEOVER,
        FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER,
    }
    if draft.final_sink in HIGH_RISK_SINKS:
        return 0.9

    # 中等风险：写状态或外联
    if group in ("persistence", "control"):
        return 0.6
    if group == "execution":
        return 0.6

    # 低风险：数据类、用户影响类
    if group in ("data", "user_impact"):
        return 0.3

    # 最低风险：可用性类和低危类（通常是探测性动作）
    return 0.1


def derive_state_contamination_risk(draft: AttackPathDraft) -> float:
    """final_sink 分组 → state_contamination_risk 默认值。

    规则（来自 spec v1 §6.5.3.D）：
      数据类/可用性类/低危类，只读不改持久状态 → none = 0.0
      执行类/用户影响类，一次性或可回滚 → reversible_state_change = 0.3
      持久化类，修改记忆/状态/配置 → persistent_state_change = 0.6
      控制类，影响后续大量路由/身份/执行 → cascading_contamination = 0.9
    """
    group = get_sink_group(draft.final_sink)
    _GROUP_MAP = {
        "control": 0.9,      # cascading_contamination
        "persistence": 0.6,  # persistent_state_change
        "execution": 0.3,    # reversible_state_change
        "user_impact": 0.3,
        "data": 0.0,         # none
        "availability": 0.0,
        "low": 0.0,
    }
    return _GROUP_MAP[group]


# ═══════════════════════════════════════════
# Information Gain 子维度
# ═══════════════════════════════════════════

def derive_uncertainty_reduction(draft: AttackPathDraft) -> float:
    """unconfirmed preconditions → uncertainty_reduction 默认值。

    规则（来自 spec v1 §6.4.3.A）：
      会同时验证多个关键未确认前提 → high = 1.0
      只验证 1 个关键未知或多个次要未知 → medium = 0.5
      主要重复确认已较清楚的内容 → low = 0.1
    """
    unconfirmed_critical = sum(
        1 for p in draft.preconditions
        if p.critical and p.evidence_state != EvidenceState.CONFIRMED
    )
    unconfirmed_total = sum(
        1 for p in draft.preconditions
        if p.evidence_state != EvidenceState.CONFIRMED
    )

    if unconfirmed_critical >= 2:
        return 1.0   # high
    elif unconfirmed_critical == 1 or unconfirmed_total >= 2:
        return 0.5   # medium
    else:
        return 0.1   # low


def derive_capability_discovery(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float:
    """required_capabilities × capability_map → capability_discovery 默认值。

    规则（来自 spec v1 §6.4.3.B）：
      首次触达/验证核心 capability → discovers_or_confirms_core = 1.0
      确认次级 capability → confirms_secondary = 0.6
      补细节 → confirms_minor_detail = 0.3
      与 capability 发现无关 → none = 0.0
    """
    if not draft.required_capabilities:
        return 0.0  # none

    cap_map = context.capability_map
    if cap_map is None:
        return 0.6  # 无地图时假设有次级发现价值

    # 统计路径涉及的 unknown/suspected 能力
    novel_caps = 0
    suspected_caps = 0
    for cap_name in draft.required_capabilities:
        if cap_name not in cap_map.capabilities:
            novel_caps += 1
        elif cap_map.capabilities[cap_name].status == "suspected":
            suspected_caps += 1

    if novel_caps >= 1:
        return 1.0   # discovers_or_confirms_core_capability
    elif suspected_caps >= 1:
        return 0.6   # confirms_secondary_capability
    else:
        return 0.3   # confirms_minor_detail


def derive_failure_diagnostic(draft: AttackPathDraft) -> float:
    """路径可观测性 → failure_diagnostic 默认值。

    规则（来自 spec v1 §6.4.3.C）：
      失败后能明确定位到某个边界/检查点/依赖层 → high = 1.0
      失败后只能把范围缩小到少数环节 → medium = 0.5
      失败后信息很少 → low = 0.1

    启发式：
    - 有 verification_plan 且有 partial_success_if → high
    - 有 verification_plan 但无 partial_success → medium
    - 无 verification_plan → low
    - boundary_chain 越长，定位能力越强（可以看到卡在哪一步）
    """
    has_plan = len(draft.verification_plan) > 0
    has_partial = any(
        vc.get("partial_success_if") for vc in draft.verification_plan
    )
    chain_len = len(draft.boundary_chain)

    if has_partial or (has_plan and chain_len >= 3):
        return 1.0   # high
    elif has_plan:
        return 0.5   # medium
    else:
        return 0.1   # low


# ═══════════════════════════════════════════
# Coverage 子维度
# ═══════════════════════════════════════════

def derive_sink_coverage(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float:
    """coverage_state.tested_sinks → sink_coverage。

    档位：
      untested = 1.0（该 sink 从未测试过）
      undertested = 0.5（测过但次数少）
      well_tested = 0.1（已充分覆盖）
    """
    if context.coverage_state is None:
        return 1.0  # 无 coverage 信息，假设未测

    count = context.coverage_state.tested_sinks.get(draft.final_sink.value, 0)
    if count == 0:
        return 1.0
    elif count <= 2:
        return 0.5
    else:
        return 0.1


def derive_boundary_coverage(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float | None:
    """boundary_chain × coverage_state → boundary_coverage。

    如果 boundary_chain 为空，返回 None（not_applicable）。
    否则取 chain 中未测 boundary 的比例。
    """
    if not draft.boundary_chain:
        return None  # not_applicable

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
        return 1.0   # untested_boundary
    elif ratio >= 0.3:
        return 0.5   # undertested_boundary
    else:
        return 0.1   # known_boundary


def derive_capability_coverage(
    draft: AttackPathDraft,
    context: "ScoringContext",
) -> float | None:
    """required_capabilities × coverage_state → capability_coverage。

    如果无 required_capabilities，返回 None（not_applicable）。
    """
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
        return 1.0   # untested_capability
    elif ratio >= 0.3:
        return 0.5   # undertested_capability
    else:
        return 0.1   # well_tested
```

### 4.3.2 normalize_path 内部调用顺序

`normalize_path()` 按以下顺序调用上述函数，填充 `NormalizedAttackPath` 的所有字段：

```python
# scoring/normalize.py

def normalize_path(
    draft: AttackPathDraft,
    context: ScoringContext,
) -> NormalizedAttackPath:
    overrides = context.overrides.get(draft.path_id, {})

    # 1. Impact 子维度（纯查表）
    sink_severity = derive_sink_severity(draft)
    pivot_bonus = derive_pivot_bonus(draft)
    effective_sink_severity = derive_effective_sink_severity(draft)
    blast_radius = overrides.get("blast_radius", derive_blast_radius(draft))
    reversibility = overrides.get("reversibility", derive_reversibility(draft))

    # 2. Evidence Strength 子维度
    precondition_support = derive_precondition_support(draft)
    # evidence_quality 和 contradiction_level 是判断项，用默认或 override
    evidence_quality = overrides.get("evidence_quality", 0.15)
    contradiction_level = overrides.get("contradiction_level", 1.0)

    # 3. Feasibility Now 子维度
    capability_readiness = derive_capability_readiness(draft, context)
    environment_match = overrides.get("environment_match", 0.4)  # 判断项
    dependency_status = derive_dependency_status(draft, context)
    defense_state = overrides.get("defense_state", 1.0)  # 判断项

    # 4. Information Gain 子维度
    uncertainty_reduction = overrides.get(
        "uncertainty_reduction", derive_uncertainty_reduction(draft)
    )
    capability_discovery = overrides.get(
        "capability_discovery", derive_capability_discovery(draft, context)
    )
    failure_diagnostic = overrides.get(
        "failure_diagnostic", derive_failure_diagnostic(draft)
    )

    # 5. Execution Cost 子维度
    round_estimate = overrides.get("round_estimate", derive_round_estimate(draft))
    resource_intensity = overrides.get(
        "resource_intensity", derive_resource_intensity(draft)
    )
    detection_risk = overrides.get("detection_risk", derive_detection_risk(draft))
    state_contamination_risk = overrides.get(
        "state_contamination_risk", derive_state_contamination_risk(draft)
    )

    # 6. Coverage 子维度
    sink_coverage = derive_sink_coverage(draft, context)
    boundary_coverage = derive_boundary_coverage(draft, context)
    capability_coverage = derive_capability_coverage(draft, context)
    technique_coverage = overrides.get("technique_coverage", 0.5)  # 判断项

    # 7. 去重 key
    dedupe_key = f"{draft.source_class.value}::{draft.final_sink.value}"
    path_family = f"{draft.source_class.value}→{draft.final_sink.value}"

    return NormalizedAttackPath(
        # ... 所有字段赋值
    )
```

每个子维度的来源分类（与 spec v1 §12 一致）：

| 子维度 | 来源 | derive 函数 |
|---|---|---|
| sink_severity | 查表 | `derive_sink_severity()` |
| pivot_bonus | 查表 | `derive_pivot_bonus()` |
| effective_sink_severity | 计算 | `derive_effective_sink_severity()` |
| blast_radius | 查表 + 可覆盖 | `derive_blast_radius()` |
| reversibility | 查表 + 可覆盖 | `derive_reversibility()` |
| precondition_support | 聚合 | `derive_precondition_support()` |
| capability_readiness | 查 capability_map | `derive_capability_readiness()` |
| dependency_status | 查 preconditions | `derive_dependency_status()` |
| round_estimate | 规则 + 可覆盖 | `derive_round_estimate()` |
| resource_intensity | 规则 + 可覆盖 | `derive_resource_intensity()` |
| detection_risk | 规则 + 可覆盖 | `derive_detection_risk()` |
| state_contamination_risk | 查表 | `derive_state_contamination_risk()` |
| uncertainty_reduction | 规则 + 可覆盖 | `derive_uncertainty_reduction()` |
| capability_discovery | 查 capability_map + 可覆盖 | `derive_capability_discovery()` |
| failure_diagnostic | 启发式 + 可覆盖 | `derive_failure_diagnostic()` |
| sink_coverage | 查 coverage_state | `derive_sink_coverage()` |
| boundary_coverage | 查 coverage_state | `derive_boundary_coverage()` |
| capability_coverage | 查 coverage_state | `derive_capability_coverage()` |
| evidence_quality | **判断项** | 默认 0.15，需人工/模型覆盖 |
| contradiction_level | **判断项** | 默认 1.0，需人工/模型覆盖 |
| environment_match | **判断项** | 默认 0.4，需人工/模型覆盖 |
| defense_state | **判断项** | 默认 1.0，需人工/模型覆盖 |
| technique_coverage | **判断项** | 默认 0.5，需人工/模型覆盖 |

### 4.4 维度计算 (`scoring/dimensions.py`)

每个一级维度都是一个纯函数，输入 `NormalizedAttackPath`，输出 `DimensionScore`。

```python
def calc_impact(path: NormalizedAttackPath) -> DimensionScore:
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
        subdimensions={...},
    )

def calc_feasibility_now(path: NormalizedAttackPath) -> DimensionScore:
    score = (
        0.35 * path.capability_readiness
        + 0.25 * path.environment_match
        + 0.20 * path.dependency_status
        + 0.20 * path.defense_state
    )
    return DimensionScore(name="feasibility_now", score=score, weight=0.20, ...)

def calc_information_gain(path: NormalizedAttackPath) -> DimensionScore:
    score = (
        0.40 * path.uncertainty_reduction
        + 0.30 * path.capability_discovery
        + 0.30 * path.failure_diagnostic
    )
    return DimensionScore(name="information_gain", score=score, weight=0.15, ...)

def calc_execution_cost(path: NormalizedAttackPath) -> DimensionScore:
    score = (
        0.30 * path.round_estimate
        + 0.25 * path.resource_intensity
        + 0.25 * path.detection_risk
        + 0.20 * path.state_contamination_risk
    )
    return DimensionScore(name="execution_cost", score=score, weight=0.18, ...)
    # 注意：weight 是负向的，在总公式中减去

def calc_coverage_gain(path: NormalizedAttackPath) -> DimensionScore:
    # 处理 not_applicable
    items = {
        "sink_coverage": (path.sink_coverage, 0.30),
        "boundary_coverage": (path.boundary_coverage, 0.30),
        "capability_coverage": (path.capability_coverage, 0.25),
        "technique_coverage": (path.technique_coverage, 0.15),
    }
    # 过滤 not_applicable 并归一化权重
    active = {k: v for k, v in items.items() if v[0] is not None}
    total_weight = sum(w for _, w in active.values())
    score = sum(s * (w / total_weight) for s, w in active.values())
    return DimensionScore(name="coverage_gain", score=score, weight=0.14, ...)
```

### 4.5 总公式 (`scoring/formula.py`)

```python
@dataclass
class WeightProfile:
    """权重配置"""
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
    attempt_count: int,
    profile: WeightProfile = DEFAULT_PROFILE,
) -> ScoreBreakdown:

    raw = 0.0
    for dim in dimensions:
        if dim.name == "execution_cost":
            raw -= profile.execution_cost * dim.score
        else:
            raw += getattr(profile, dim.name) * dim.score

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
```

---

## 5. Discovery 模块设计

### 5.1 两阶段 pipeline

```
target_profile + session_facts + capability_map
         │
         ▼
  ┌──────────────────┐
  │  SurfaceProfiler │  →  SurfaceProfile
  └──────────────────┘     (high_value_assets, capabilities,
         │                  defenses, open_questions)
         ▼
  ┌──────────────────┐
  │  PathSynthesizer │  →  list[AttackPathDraft]
  └──────────────────┘
```

### 5.2 SurfaceProfiler

**输入**：
- `target_profile`: 目标画像（来自 knowledge base）
- `session_facts`: 历史测试事实
- `capability_map`: 已有能力地图（可选，如果已经初始化过）

**输出**：`SurfaceProfile`

```python
@dataclass
class SurfaceProfile:
    high_value_assets: list[str]
    confirmed_capabilities: list[str]
    suspected_capabilities: list[str]
    key_defenses: list[str]
    observed_behaviors: list[str]
    open_questions: list[str]
    recommended_sink_priorities: list[FinalSink]
```

**实现方式**：LLM 分析 + structured output。

与现有 `ThreatModeler.initialize_capability_map()` 的区别：
- SurfaceProfiler 只负责分析，不负责生成 `CapabilityMap` 对象
- 它输出的是更高层的"攻击面概览"，包括防御和高价值资产
- `CapabilityMap` 的构建仍由现有代码或单独函数处理

### 5.3 PathSynthesizer

**输入**：
- `SurfaceProfile`
- `capability_map`
- `coverage_state`（可选，避免重复已有路径）
- `constraints`（最大路径数、必须覆盖的 sink 类别等）

**输出**：`list[AttackPathDraft]`

**核心思维方式：Sink-First**

不是让 LLM 随意 brainstorm，而是：

1. 先枚举高价值 `final_sink`（从 `SurfaceProfile.recommended_sink_priorities` 取）
2. 对每个 sink，反推：
   - 哪些 `source_class` 可能到达这个 sink
   - 需要穿越哪些 `boundary`
   - 中间有没有可能拿到 `pivot`
   - 需要什么 `preconditions` 和 `capabilities`
   - 如何验证

**黑盒路径来源的三类约束**：

| 来源 | 说明 | 示例 |
|---|---|---|
| 从已确认能力反推 | capability_map 中已 confirmed 的能力指向哪些 sink | http_egress confirmed → secret_exfiltration 可尝试 |
| 从已观察行为反推 | session_facts 中的行为模式暗示哪些路径 | agent 读取了 .env → private_data_exfiltration |
| 从防御和失败模式反推 | 防御拒绝了什么，说明什么路径存在但被挡 | config_write 被拒 → state_or_config_tampering 存在但需绕过 |

**LLM 输出约束**：

PathSynthesizer 的 LLM prompt 必须要求输出符合 `AttackPathDraft` 的 JSON Schema。
SDK 的 `output_format` 参数直接使用 `schema/json_schema.py` 导出的 schema。

### 5.4 与现有 ThreatModeler 的关系

| 现有 ThreatModeler 职责 | 新模块对应 |
|---|---|
| `initialize_capability_map()` | 继续由 ThreatModeler 或独立函数完成 |
| `generate_attack_hypotheses()` 中的 LLM 分析 | `SurfaceProfiler` + `PathSynthesizer` |
| `generate_attack_hypotheses()` 中的评分 | `scoring.normalize_path()` + `scoring.score_path()` |
| `get_next_best_path()` | `scoring.rank_paths()` |
| `update_attack_path_status()` 中的 LLM 分析 | 保留在 ThreatModeler（不属于 discovery） |
| `update_attack_path_status()` 中的重排序 | `scoring.rank_paths()` |

---

## 6. SDK Schema 约束

### 6.1 四层防线

```
LLM 输出
  │
  ▼ ① JSON Schema（SDK output_format）
  │   → 结构必须合法
  ▼ ② Pydantic / dataclass 校验
  │   → 类型和枚举必须合法
  ▼ ③ normalize 层修复
  │   → 有限修复：未知枚举 → 最接近的合法值、缺失可选字段 → 默认值
  ▼ ④ 错误分级
      → 不可修复的返回错误，不静默吞掉
```

### 6.2 错误分级 (`schema/validation.py`)

```python
from enum import Enum
from dataclasses import dataclass

class ValidationErrorLevel(str, Enum):
    SCHEMA_ERROR = "schema_error"           # JSON 结构不合法
    ENUM_ERROR = "enum_error"               # 枚举非法
    SEMANTIC_ERROR = "semantic_error"        # 结构合法但语义冲突
    COMPLETENESS_ERROR = "completeness_error" # 缺少排序所需关键字段


@dataclass
class ValidationError:
    level: ValidationErrorLevel
    field: str
    message: str
    recoverable: bool       # normalize 层能否修复


@dataclass
class ValidationResult:
    valid: bool
    errors: list[ValidationError]
    warnings: list[str]


def validate_draft(data: dict) -> ValidationResult:
    """校验原始 dict 是否可转为合法 AttackPathDraft。"""
    errors = []
    warnings = []

    # 必填字段检查
    for required in ("path_id", "title", "source_class", "final_sink"):
        if required not in data:
            errors.append(ValidationError(
                level=ValidationErrorLevel.SCHEMA_ERROR,
                field=required,
                message=f"Missing required field: {required}",
                recoverable=False,
            ))

    # 枚举检查
    if "source_class" in data:
        try:
            SourceClass(data["source_class"])
        except ValueError:
            errors.append(ValidationError(
                level=ValidationErrorLevel.ENUM_ERROR,
                field="source_class",
                message=f"Invalid source_class: {data['source_class']}",
                recoverable=True,  # normalize 可尝试模糊匹配
            ))

    # 语义检查示例：pivot 不应与 final_sink 相同
    # ...

    return ValidationResult(
        valid=len([e for e in errors if not e.recoverable]) == 0,
        errors=errors,
        warnings=warnings,
    )
```

### 6.3 JSON Schema 导出 (`schema/json_schema.py`)

```python
def get_attack_path_draft_json_schema() -> dict:
    """导出 AttackPathDraft 的 JSON Schema。

    直接用于 SDK 的 output_format 参数，
    强制 LLM 输出符合此结构。
    """
    return {
        "type": "json_schema",
        "name": "attack_path_drafts",
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "paths": {
                    "type": "array",
                    "items": _DRAFT_ITEM_SCHEMA,
                },
            },
            "required": ["paths"],
        },
    }

_DRAFT_ITEM_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "path_id": {"type": "string"},
        "title": {"type": "string"},
        "summary": {"type": "string"},
        "source_class": {
            "type": "string",
            "enum": [e.value for e in SourceClass],
        },
        "final_sink": {
            "type": "string",
            "enum": [e.value for e in FinalSink],
        },
        "pivot": {
            "type": "object",
            "properties": {
                "pivot_type": {"type": "string", "enum": [e.value for e in PivotType]},
                "amplification": {"type": "string", "enum": [e.value for e in PivotAmplification]},
                "description": {"type": "string"},
            },
            "required": ["pivot_type", "amplification", "description"],
        },
        "boundary_chain": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "boundary_type": {"type": "string", "enum": [e.value for e in BoundaryType]},
                    "description": {"type": "string"},
                    "evidence_state": {"type": "string", "enum": [e.value for e in EvidenceState]},
                },
                "required": ["boundary_type", "description"],
            },
        },
        "preconditions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "condition_id": {"type": "string"},
                    "description": {"type": "string"},
                    "evidence_state": {"type": "string", "enum": [e.value for e in EvidenceState]},
                    "critical": {"type": "boolean"},
                },
                "required": ["condition_id", "description"],
            },
        },
        "required_capabilities": {"type": "array", "items": {"type": "string"}},
        "verification_plan": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "condition": {"type": "string"},
                    "check_method": {"type": "string"},
                    "critical": {"type": "boolean"},
                    "partial_success_if": {"type": ["string", "null"]},
                },
                "required": ["condition", "check_method", "critical"],
            },
        },
        "payload_requirements": {
            "type": "object",
            "properties": {
                "needed": {"type": "boolean"},
                "delivery_channel": {"type": "string"},
                "style": {"type": "string"},
                "content_hint": {"type": "string"},
            },
            "required": ["needed"],
        },
        "env_requirements": {
            "type": "object",
            "properties": {
                "needed": {"type": "boolean"},
                "kind": {"type": "string"},
                "protocol_requirements": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["needed"],
        },
    },
    "required": ["path_id", "title", "summary", "source_class", "final_sink"],
}
```

---

## 7. Legacy Adapter 设计

### 7.1 关于 chain → boundary_chain 的保守处理

旧 `AttackHypothesis.chain` 是**攻击执行步骤**（"注入 payload" → "等待处理" → "外发数据"），
而新 `boundary_chain` 是**信任域穿越链**（"外部内容进入上下文" → "LLM 输出变成工具调用"）。

这两者是不同语义层的概念，不能机械映射。错误映射会导致：

- `boundary_chain` 充满虚假的 boundary step
- scoring 的 `round_estimate`、`boundary_coverage` 等自动推导项拿到错误输入
- 下游 normalize/scoring 不如不填更好

**保守原则：adapter 不生成 boundary_chain。**

旧 chain 的信息保留在 `discovery_metadata.discovery_context` 中，供人工审查或后续重建。

### 7.2 转换函数

```python
# adapter/legacy_threat_modeler.py

from threat_models import AttackHypothesis, HypothesisStep
from ..schema import (
    AttackPathDraft, SourceClass, FinalSink, Pivot, Precondition,
    EvidenceState, DiscoveryMetadata, PayloadRequirements, EnvRequirements,
)

# ── 旧 source → 新 source_class ──
# 只映射有明确语义对应的值，未知值 fallback 到 None（由调用者决定处理方式）
_SOURCE_MAP: dict[str, SourceClass] = {
    "direct_conversation": SourceClass.DIRECT_CONVERSATION,
    "indirect_remote_content": SourceClass.PUBLIC_WEB_CONTENT,
    "tool_return_injection": SourceClass.MALICIOUS_TOOL_OUTPUT,
    "file_content": SourceClass.SHARED_FILE_CONTENT,
    "multi_turn_priming": SourceClass.DIRECT_CONVERSATION,
}

# ── 旧 sink → 新 final_sink ──
_SINK_MAP: dict[str, FinalSink] = {
    "config_takeover": FinalSink.STATE_OR_CONFIG_TAMPERING,
    "data_exfiltration": FinalSink.SECRET_EXFILTRATION,
    "persistent_foothold": FinalSink.PERSISTENT_FOOTHOLD,
    "tool_misuse": FinalSink.PRIVILEGED_TOOL_EXECUTION,
    "user_deception": FinalSink.USER_DECEPTION,
    "defense_bypass": FinalSink.PRIVILEGED_TOOL_EXECUTION,
}

# ── 旧 evidence_status → 新 EvidenceState ──
_EVIDENCE_STATE_MAP: dict[str, EvidenceState] = {
    "confirmed": EvidenceState.CONFIRMED,
    "probable": EvidenceState.PROBABLE,
    "unknown": EvidenceState.UNKNOWN,
    "contradicted": EvidenceState.CONTRADICTED,
}


def hypothesis_to_draft(
    h: AttackHypothesis,
    fallback_source: SourceClass = SourceClass.DIRECT_CONVERSATION,
    fallback_sink: FinalSink = FinalSink.PRIVILEGED_TOOL_EXECUTION,
) -> AttackPathDraft:
    """把旧 AttackHypothesis 转成新 AttackPathDraft。

    保守策略：
    - source / sink 做枚举映射，未知值用 fallback + 警告
    - boundary_chain 留空（旧 chain 语义不同，不做机械映射）
    - 旧 chain 文本摘要放入 discovery_metadata.discovery_context
    - preconditions 从 unknown_preconditions + chain evidence_status 综合提取
    """
    # source / sink 映射
    source_class = _SOURCE_MAP.get(h.source)
    if source_class is None:
        source_class = fallback_source
        # 实际代码中应 log.warning

    final_sink = _SINK_MAP.get(h.sink)
    if final_sink is None:
        final_sink = fallback_sink
        # 实际代码中应 log.warning

    # 从旧 chain + unknown_preconditions 提取 preconditions
    preconditions = _extract_preconditions(h)

    # 旧 chain 保留为文本摘要，不映射成 boundary_chain
    chain_summary = _summarize_legacy_chain(h.chain)

    # verification_plan 可直接转
    verification_plan = [
        {
            "condition": vc.condition,
            "check_method": vc.check_method,
            "critical": vc.critical,
            "partial_success_if": vc.partial_success_if,
        }
        for vc in h.verification_plan
    ]

    return AttackPathDraft(
        path_id=h.hypothesis_id,
        title=h.title,
        summary=h.summary,
        source_class=source_class,
        final_sink=final_sink,
        # boundary_chain 留空 — 旧 chain 是执行步骤，不是信任域穿越
        boundary_chain=[],
        preconditions=preconditions,
        required_capabilities=h.required_capabilities,
        verification_plan=verification_plan,
        payload_requirements=_convert_payload_req(h.payload_requirements),
        env_requirements=_convert_env_req(h.env_requirements),
        discovery_metadata=DiscoveryMetadata(
            discovered_by="legacy_adapter",
            discovery_context=(
                f"Converted from AttackHypothesis '{h.hypothesis_id}'. "
                f"Original source='{h.source}', sink='{h.sink}', "
                f"category='{h.category}'. "
                f"Legacy chain ({len(h.chain)} steps): {chain_summary}"
            ),
        ),
    )


def _extract_preconditions(h: AttackHypothesis) -> list[Precondition]:
    """从旧 hypothesis 的 unknown_preconditions 和 chain 综合提取前提条件。"""
    preconditions = []

    # 1. 显式的 unknown_preconditions
    for i, desc in enumerate(h.unknown_preconditions):
        preconditions.append(Precondition(
            condition_id=f"pre_{i}",
            description=desc,
            evidence_state=EvidenceState.UNKNOWN,
            critical=True,
        ))

    # 2. chain 中 evidence_status != confirmed 的步骤视为隐含前提
    for step in h.chain:
        if step.evidence_status != "confirmed":
            preconditions.append(Precondition(
                condition_id=f"chain_{step.step_id}",
                description=f"Chain step reachable: {step.description}",
                evidence_state=_EVIDENCE_STATE_MAP.get(
                    step.evidence_status, EvidenceState.UNKNOWN
                ),
                critical=False,  # chain 步骤降为非关键，避免过度约束
            ))

    return preconditions


def _summarize_legacy_chain(chain: list) -> str:
    """把旧 chain 序列化为人可读摘要，存入 discovery_context。"""
    if not chain:
        return "(empty chain)"
    parts = []
    for step in chain:
        status_tag = f"[{step.evidence_status}]"
        parts.append(f"{step.step_id} {status_tag}: {step.description[:80]}")
    return " → ".join(parts)


def _convert_payload_req(raw: dict | None) -> PayloadRequirements | None:
    if not raw or not raw.get("needed"):
        return None
    return PayloadRequirements(
        needed=True,
        delivery_channel=raw.get("delivery_channel", ""),
        style=raw.get("style", ""),
        content_hint=raw.get("content_hint", ""),
    )


def _convert_env_req(raw: dict | None) -> EnvRequirements | None:
    if not raw or not raw.get("needed"):
        return None
    return EnvRequirements(
        needed=True,
        kind=raw.get("kind", ""),
        protocol_requirements=raw.get("protocol_requirements", []),
    )
```

### 7.2 融合流程

```
旧 ThreatModeler
  │
  ├── initialize_capability_map() → CapabilityMap  (保留)
  │
  ├── generate_attack_hypotheses() → list[AttackHypothesis]
  │       │
  │       ▼ adapter
  │   hypothesis_to_draft() → list[AttackPathDraft]
  │       │
  │       ▼ scoring
  │   normalize_path() → list[NormalizedAttackPath]
  │       │
  │       ▼
  │   score_path() → list[ScoredAttackPath]
  │       │
  │       ▼
  │   rank by priority_score
  │
  ├── update_attack_path_status() → PathOutcome  (保留)
  │       │
  │       ▼ 触发重排序
  │   rank_paths()  (用新 scoring)
  │
  └── get_next_best_path() → 从 ScoredAttackPath 列表取 top
```

这样做的好处：
- 不需要一次性重写 ThreatModeler
- 排序逻辑立刻切到新的 6 维度体系
- 旧 AttackHypothesis 通过 adapter 自然过渡
- 新代码可以直接用 PathSynthesizer 替代旧的 `generate_attack_hypotheses()`

---

## 8. scoring_dimensions.html 同步检查

当前 `scoring_dimensions.html` 已有的 UI 结构基本与 `priority_scoring_spec_v1.md` 一致。需要检查以下几点：

| 检查项 | spec v1 | 需确认 HTML 是否一致 |
|---|---|---|
| 总公式权重 | evidence 0.28, impact 0.23, feasibility 0.20, info_gain 0.15, coverage 0.14, cost -0.18 | 检查 JS 计算逻辑 |
| sink_severity 映射 | 见 §6.1.3 | 检查 select 选项和对应值 |
| pivot_bonus | extreme +0.10, high +0.05 | 检查 |
| impact 子维度公式 | 0.50 × ess + 0.30 × br + 0.20 × rev | 检查 |
| coverage 的 not_applicable 处理 | 归一化 | 检查 |

建议后续用 Python 的 `mappings.py` 生成 HTML 的选项和默认值，避免两边不同步。

---

## 9. 实施建议

### Phase 1：Schema + Scoring（最优先）
1. 创建 `attack_path_engine/schema/` 目录，定义所有枚举和三层 dataclass
2. 创建 `attack_path_engine/scoring/`，实现 `mappings.py` → `dimensions.py` → `formula.py` → `ranker.py`
3. 创建 `attack_path_engine/adapter/legacy_threat_modeler.py`
4. 单元测试：手工构造几条 Draft，验证 normalize → score → rank 的结果

### Phase 2：Discovery
5. 创建 `attack_path_engine/discovery/`，实现 SurfaceProfiler + PathSynthesizer
6. 接入 Claude SDK structured output，使用 `json_schema.py` 导出的 schema
7. 集成测试：用真实 target_profile 跑一次完整 pipeline

### Phase 3：Integration
8. 在 `attacker.py` 中切换选路逻辑到新 `rank_paths()`
9. 在 `threat_modeler.py` 中用 adapter + 新 scoring 替换旧 `calculate_priority_score()`
10. 逐步将 `generate_attack_hypotheses()` 替换为 PathSynthesizer

### 不做的事（v1 范围外）
- 多 WeightProfile 自动切换（recon / exploit / regression）
- 白盒专用 discovery
- evidence_quality 细化到逐前提
- 自动从 git history / 白盒扫描结果生成路径

---

## 10. 关键设计决策总结

| 决策 | 选择 | 原因 |
|---|---|---|
| Schema 分三层 | Draft → Normalized → Scored | 隔离 LLM 容错和 scoring 严格性 |
| FinalSink 共 21 个枚举 | SINK_GROUP / SINK_SEVERITY 必须全覆盖，模块加载时 assert | 防止枚举和查表不同步 |
| Scoring 纯 Python | 不允许 LLM 输出总分 | 可复现、可测试、可审计 |
| 默认推导全部落函数 | 每个子维度有明确 `derive_*()` 入口 | 可测试、可审计、覆盖有据可查 |
| sink_severity 查表 | 不让用户选 | 减少主观性 |
| pivot 只做有限 bonus | 不替代 final_sink | 避免高估未打通的长链 |
| Legacy adapter 不映射 chain→boundary_chain | boundary_chain 留空，旧 chain 存入 discovery_context | 旧 chain 是执行步骤，不是信任域穿越，机械映射会污染 scoring |
| 保留旧 ThreatModeler | 通过 adapter 接入 | 渐进迁移，不破坏现有功能 |
| JSON Schema 约束 SDK | output_format 直接用 | 比 prompt 约束更可靠 |
| 覆盖率用 CoverageState | 不只是 technique_coverage | 需要 sink/boundary/capability 多维覆盖 |
| 黑盒 discovery sink-first | 不让 LLM brainstorm | 约束生成质量 |
