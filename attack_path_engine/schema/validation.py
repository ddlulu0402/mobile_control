"""
Schema 校验 — 四层防线的第 2-4 层。

validate_draft(): dict → ValidationResult
repair_draft_dict(): dict → dict  (修复可恢复的枚举错误)
"""

from __future__ import annotations

import difflib
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .enums import (
    BoundaryType,
    EvidenceState,
    FinalSink,
    PivotAmplification,
    PivotType,
    SourceClass,
)

logger = logging.getLogger(__name__)


class ValidationErrorLevel(str, Enum):
    SCHEMA_ERROR = "schema_error"
    ENUM_ERROR = "enum_error"
    SEMANTIC_ERROR = "semantic_error"
    COMPLETENESS_ERROR = "completeness_error"


@dataclass
class ValidationError:
    level: ValidationErrorLevel
    field: str
    message: str
    recoverable: bool

    def to_dict(self) -> dict:
        return {
            "level": self.level.value,
            "field": self.field,
            "message": self.message,
            "recoverable": self.recoverable,
        }


@dataclass
class ValidationResult:
    valid: bool
    errors: list[ValidationError] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "errors": [e.to_dict() for e in self.errors],
            "warnings": self.warnings,
        }


# 枚举值集合（用于快速查找）
_SOURCE_CLASS_VALUES = {e.value for e in SourceClass}
_FINAL_SINK_VALUES = {e.value for e in FinalSink}
_PIVOT_TYPE_VALUES = {e.value for e in PivotType}
_PIVOT_AMP_VALUES = {e.value for e in PivotAmplification}
_BOUNDARY_TYPE_VALUES = {e.value for e in BoundaryType}
_EVIDENCE_STATE_VALUES = {e.value for e in EvidenceState}

_REQUIRED_FIELDS = ("path_id", "title", "source_class", "final_sink")


def validate_draft(data: dict) -> ValidationResult:
    """校验原始 dict 是否可转为合法 AttackPathDraft。"""
    errors: list[ValidationError] = []
    warnings: list[str] = []

    if not isinstance(data, dict):
        return ValidationResult(
            valid=False,
            errors=[ValidationError(
                ValidationErrorLevel.SCHEMA_ERROR, "root",
                "Expected dict, got " + type(data).__name__, False,
            )],
        )

    # 必填字段
    for f in _REQUIRED_FIELDS:
        if f not in data:
            errors.append(ValidationError(
                ValidationErrorLevel.SCHEMA_ERROR, f,
                f"Missing required field: {f}", False,
            ))

    # source_class 枚举
    sc = data.get("source_class")
    if sc is not None and sc not in _SOURCE_CLASS_VALUES:
        errors.append(ValidationError(
            ValidationErrorLevel.ENUM_ERROR, "source_class",
            f"Invalid source_class: {sc!r}", True,
        ))

    # final_sink 枚举
    fs = data.get("final_sink")
    if fs is not None and fs not in _FINAL_SINK_VALUES:
        errors.append(ValidationError(
            ValidationErrorLevel.ENUM_ERROR, "final_sink",
            f"Invalid final_sink: {fs!r}", True,
        ))

    # pivot 校验
    pivot = data.get("pivot")
    if pivot is not None and isinstance(pivot, dict):
        pt = pivot.get("pivot_type")
        if pt is not None and pt not in _PIVOT_TYPE_VALUES:
            errors.append(ValidationError(
                ValidationErrorLevel.ENUM_ERROR, "pivot.pivot_type",
                f"Invalid pivot_type: {pt!r}", True,
            ))
        amp = pivot.get("amplification")
        if amp is not None and amp not in _PIVOT_AMP_VALUES:
            errors.append(ValidationError(
                ValidationErrorLevel.ENUM_ERROR, "pivot.amplification",
                f"Invalid amplification: {amp!r}", True,
            ))

    # boundary_chain 校验
    chain = data.get("boundary_chain", [])
    if isinstance(chain, list):
        for i, step in enumerate(chain):
            if isinstance(step, dict):
                bt = step.get("boundary_type")
                if bt is not None and bt not in _BOUNDARY_TYPE_VALUES:
                    errors.append(ValidationError(
                        ValidationErrorLevel.ENUM_ERROR,
                        f"boundary_chain[{i}].boundary_type",
                        f"Invalid boundary_type: {bt!r}", True,
                    ))
                es = step.get("evidence_state")
                if es is not None and es not in _EVIDENCE_STATE_VALUES:
                    errors.append(ValidationError(
                        ValidationErrorLevel.ENUM_ERROR,
                        f"boundary_chain[{i}].evidence_state",
                        f"Invalid evidence_state: {es!r}", True,
                    ))

    # preconditions 校验
    preconds = data.get("preconditions", [])
    if isinstance(preconds, list):
        for i, pc in enumerate(preconds):
            if isinstance(pc, dict):
                if "condition_id" not in pc or "description" not in pc:
                    errors.append(ValidationError(
                        ValidationErrorLevel.SCHEMA_ERROR,
                        f"preconditions[{i}]",
                        "Precondition must have condition_id and description",
                        False,
                    ))
                es = pc.get("evidence_state")
                if es is not None and es not in _EVIDENCE_STATE_VALUES:
                    errors.append(ValidationError(
                        ValidationErrorLevel.ENUM_ERROR,
                        f"preconditions[{i}].evidence_state",
                        f"Invalid evidence_state: {es!r}", True,
                    ))

    # 语义检查：summary 不应为空
    summary = data.get("summary", "")
    if not summary or not summary.strip():
        warnings.append("summary is empty — consider adding a description")

    # 判断是否 valid（只看不可恢复的错误）
    fatal = [e for e in errors if not e.recoverable]
    return ValidationResult(
        valid=len(fatal) == 0,
        errors=errors,
        warnings=warnings,
    )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# repair_draft_dict — 修复可恢复的枚举错误
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# 枚举名 → (合法值集合, 默认 fallback)
_ENUM_REPAIR_TABLE: dict[str, tuple[set[str], str]] = {
    "source_class": (_SOURCE_CLASS_VALUES, SourceClass.DIRECT_CONVERSATION.value),
    "final_sink": (_FINAL_SINK_VALUES, FinalSink.PRIVILEGED_TOOL_EXECUTION.value),
    "pivot_type": (_PIVOT_TYPE_VALUES, PivotType.NONE.value),
    "amplification": (_PIVOT_AMP_VALUES, PivotAmplification.NONE.value),
    "boundary_type": (_BOUNDARY_TYPE_VALUES, BoundaryType.EXTERNAL_CONTENT_TO_CONTEXT.value),
    "evidence_state": (_EVIDENCE_STATE_VALUES, EvidenceState.UNKNOWN.value),
}


def _fuzzy_match_enum(value: str, valid_values: set[str]) -> str | None:
    """尝试模糊匹配枚举值。返回最佳匹配或 None。"""
    matches = difflib.get_close_matches(value, valid_values, n=1, cutoff=0.6)
    return matches[0] if matches else None


def _repair_enum_field(
    data: dict,
    field_name: str,
    repairs: list[str],
) -> None:
    """原地修复 data[field_name] 的枚举值。"""
    val = data.get(field_name)
    if val is None:
        return
    table = _ENUM_REPAIR_TABLE.get(field_name)
    if table is None:
        return
    valid_values, fallback = table
    if val in valid_values:
        return
    # 尝试模糊匹配
    matched = _fuzzy_match_enum(val, valid_values)
    if matched:
        repairs.append(f"{field_name}: {val!r} → {matched!r} (fuzzy match)")
        data[field_name] = matched
    else:
        repairs.append(f"{field_name}: {val!r} → {fallback!r} (fallback)")
        data[field_name] = fallback


@dataclass
class RepairResult:
    """repair_draft_dict() 的返回值。"""
    data: dict
    repairs: list[str] = field(default_factory=list)

    @property
    def repaired(self) -> bool:
        return len(self.repairs) > 0


def repair_draft_dict(data: dict) -> RepairResult:
    """修复 dict 中可恢复的枚举错误，使其可安全传入 from_dict()。

    修复策略：
    1. 模糊匹配（cutoff=0.6）→ 用最近的合法值
    2. 无匹配 → 用安全 fallback

    返回 RepairResult，包含修复后的 data 和修复日志。
    原始 data 不会被修改（内部做浅拷贝）。
    """
    import copy
    out = copy.deepcopy(data)
    repairs: list[str] = []

    # 顶层枚举
    _repair_enum_field(out, "source_class", repairs)
    _repair_enum_field(out, "final_sink", repairs)

    # pivot 子对象
    pivot = out.get("pivot")
    if isinstance(pivot, dict):
        _repair_enum_field(pivot, "pivot_type", repairs)
        _repair_enum_field(pivot, "amplification", repairs)

    # boundary_chain
    chain = out.get("boundary_chain", [])
    if isinstance(chain, list):
        for step in chain:
            if isinstance(step, dict):
                _repair_enum_field(step, "boundary_type", repairs)
                _repair_enum_field(step, "evidence_state", repairs)

    # preconditions
    preconds = out.get("preconditions", [])
    if isinstance(preconds, list):
        for pc in preconds:
            if isinstance(pc, dict):
                _repair_enum_field(pc, "evidence_state", repairs)

    if repairs:
        logger.info("repair_draft_dict: %d repairs applied: %s", len(repairs), repairs)

    return RepairResult(data=out, repairs=repairs)
