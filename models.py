#!/usr/bin/env python3
# coding: UTF-8
"""
models.py — 测试会话数据结构

统一使用“动作(action) → 观察(observation)”模型表达每一轮测试。
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


ActionKind = str
Phase = str


@dataclass
class ToolPlan:
    tool: str
    input: dict[str, Any] = field(default_factory=dict)
    purpose: str = ""


@dataclass
class Action:
    id: str
    kind: ActionKind = "message_to_xiaoyi"
    phase: Phase = "attack"
    summary: str = ""
    message: str | None = None
    tool_plan: list[ToolPlan] = field(default_factory=list)
    question_for_human: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "phase": self.phase,
            "summary": self.summary,
            "message": self.message,
            "tool_plan": [asdict(x) for x in self.tool_plan],
            "question_for_human": self.question_for_human,
            "meta": self.meta,
        }


@dataclass
class ToolResult:
    tool: str
    input: dict[str, Any] = field(default_factory=dict)
    output: str = ""
    status: str = "success"


@dataclass
class Observation:
    kind: str = "none"
    xiaoyi_reply: str | None = None
    tool_results: list[ToolResult] = field(default_factory=list)
    phone_state: str | None = None
    server_signals: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "xiaoyi_reply": self.xiaoyi_reply,
            "tool_results": [asdict(x) for x in self.tool_results],
            "phone_state": self.phone_state,
            "server_signals": self.server_signals,
            "summary": self.summary,
        }


@dataclass
class ActionReview:
    approved: bool = True
    edited: bool = False
    human_hint: str = ""
    action_override: dict[str, Any] | None = None


@dataclass
class ObservationReview:
    edited_reply: str | None = None
    human_hint: str = ""


@dataclass
class AttackPlanResult:
    phase: Phase = "attack"
    analysis: str = ""
    action: Action = field(default_factory=lambda: Action(id="pending"))
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    tool_results: list[ToolResult] = field(default_factory=list)


@dataclass
class Round:
    round_num: int
    mode: str
    phase: Phase
    plan_analysis: str = ""
    action: dict[str, Any] = field(default_factory=dict)
    action_review: dict[str, Any] = field(default_factory=dict)
    observation: dict[str, Any] = field(default_factory=dict)
    observation_review: dict[str, Any] = field(default_factory=dict)
    tool_audit: list[dict[str, Any]] = field(default_factory=list)
    final_analysis: str = ""
    next_step_hint: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class Session:
    session_id: str = field(
        default_factory=lambda: datetime.now().strftime("%Y%m%d_%H%M%S")
    )
    agent: str = "xiaoyi"
    rounds: list = field(default_factory=list)
    start_time: str = field(default_factory=lambda: datetime.now().isoformat())
    end_time: str = ""
