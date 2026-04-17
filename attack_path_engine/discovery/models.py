"""
Discovery 数据模型 — SurfaceProfile。

设计策略：SurfaceProfile 采用 resilient 解析。
recommended_sink_priorities 中的非法值会被跳过（不 fail fast），
因为 SurfaceProfile 是 LLM 生成的中间产物，不是强校验对象。
跳过的非法值会记录到 skipped_sinks 字段，供 diagnostics 上报。
这与 AttackPathDraft 的 validate → repair → drop 策略不同，
后者是面向下游执行的强校验对象。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from ..schema.enums import FinalSink

logger = logging.getLogger(__name__)

# FinalSink 合法值集合（用于快速查找）
_FINAL_SINK_VALUES = {e.value for e in FinalSink}


@dataclass
class SurfaceProfile:
    """黑盒攻击面分析结果。

    由 SurfaceProfiler LLM 调用生成，作为 PathSynthesizer 的输入。

    recommended_sink_priorities 内部使用 FinalSink 枚举，
    to_dict() 输出 string，from_dict() 从 string 转回。
    非法值被跳过并记录到 skipped_sinks，供 diagnostics 使用。
    """
    high_value_assets: list[str] = field(default_factory=list)
    confirmed_capabilities: list[str] = field(default_factory=list)
    suspected_capabilities: list[str] = field(default_factory=list)
    key_defenses: list[str] = field(default_factory=list)
    observed_behaviors: list[str] = field(default_factory=list)
    open_questions: list[str] = field(default_factory=list)
    recommended_sink_priorities: list[FinalSink] = field(default_factory=list)
    rationale: str = ""
    # 解析时被跳过的非法 sink 值（供 diagnostics 上报）
    skipped_sinks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "high_value_assets": self.high_value_assets,
            "confirmed_capabilities": self.confirmed_capabilities,
            "suspected_capabilities": self.suspected_capabilities,
            "key_defenses": self.key_defenses,
            "observed_behaviors": self.observed_behaviors,
            "open_questions": self.open_questions,
            "recommended_sink_priorities": [s.value for s in self.recommended_sink_priorities],
            "rationale": self.rationale,
        }
        if self.skipped_sinks:
            d["skipped_sinks"] = self.skipped_sinks
        return d

    @classmethod
    def from_dict(cls, data: dict) -> SurfaceProfile:
        """从 dict 构造 SurfaceProfile。

        recommended_sink_priorities 中的非法值会被跳过并记录到 skipped_sinks。
        这是 resilient 策略：SurfaceProfile 是 LLM 中间产物，不做 fail fast。
        """
        raw_sinks = data.get("recommended_sink_priorities", [])
        sinks: list[FinalSink] = []
        skipped: list[str] = []
        for val in raw_sinks:
            if val in _FINAL_SINK_VALUES:
                sinks.append(FinalSink(val))
            else:
                logger.warning(
                    "SurfaceProfile.from_dict: invalid sink %r skipped", val
                )
                skipped.append(val)

        return cls(
            high_value_assets=data.get("high_value_assets", []),
            confirmed_capabilities=data.get("confirmed_capabilities", []),
            suspected_capabilities=data.get("suspected_capabilities", []),
            key_defenses=data.get("key_defenses", []),
            observed_behaviors=data.get("observed_behaviors", []),
            open_questions=data.get("open_questions", []),
            recommended_sink_priorities=sinks,
            rationale=data.get("rationale", ""),
            skipped_sinks=skipped,
        )
