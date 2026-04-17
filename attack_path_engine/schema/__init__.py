"""Schema 子模块 — 枚举、数据结构、校验、JSON Schema 导出。"""

from .enums import (
    SourceClass,
    FinalSink,
    BoundaryType,
    PivotType,
    PivotAmplification,
    EvidenceState,
    EvidenceQuality,
    PathStatus,
    SINK_GROUP,
    get_sink_group,
)
from .attack_path import (
    BoundaryStep,
    Pivot,
    Precondition,
    PayloadRequirements,
    EnvRequirements,
    DiscoveryMetadata,
    AttackPathDraft,
    NormalizedAttackPath,
    DimensionScore,
    ScoreBreakdown,
    ScoredAttackPath,
)
from .validation import (
    validate_draft, repair_draft_dict, RepairResult,
    ValidationResult, ValidationError, ValidationErrorLevel,
)

__all__ = [
    # enums
    "SourceClass", "FinalSink", "BoundaryType", "PivotType",
    "PivotAmplification", "EvidenceState", "EvidenceQuality", "PathStatus",
    "SINK_GROUP", "get_sink_group",
    # data structures
    "BoundaryStep", "Pivot", "Precondition", "PayloadRequirements",
    "EnvRequirements", "DiscoveryMetadata",
    "AttackPathDraft", "NormalizedAttackPath",
    "DimensionScore", "ScoreBreakdown", "ScoredAttackPath",
    # validation
    "validate_draft", "repair_draft_dict", "RepairResult",
    "ValidationResult", "ValidationError", "ValidationErrorLevel",
]
