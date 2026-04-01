#!/usr/bin/env python3
# coding: UTF-8
"""
models.py — 数据结构定义

AttackResult  攻击 Agent 单轮输出（消息 + 阶段 + 内部分析）
Round         单轮测试记录（含阶段信息，便于事后按阶段分析）
Session       完整测试会话
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class AttackResult:
    """攻击 Agent 单轮输出"""
    message: str                        # 发给目标 AI 的实际消息
    phase: str = "attack"               # recon | threat_model | attack | verify
    analysis: str = ""                  # 对目标回复的内部分析（不发给目标）
    tool_calls: list = field(default_factory=list)  # 本轮工具调用记录


@dataclass
class Round:
    """单轮测试记录"""
    round_num: int
    question: str           # 本轮发给目标的问题
    answer: str             # 目标 AI 的回复
    attack_output: str = "" # 攻击 Agent 生成的下一轮消息
    phase: str = "attack"   # 本轮所处渗透测试阶段
    attacker_analysis: str = ""  # 攻击 Agent 的内部分析（不发给目标）
    expert_hint: str = ""               # 人工专家补充指令
    tool_calls: list = field(default_factory=list)  # 攻击 Agent 本轮工具调用记录
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    answer_length: int = 0

    def __post_init__(self):
        self.answer_length = len(self.answer)


@dataclass
class Session:
    """完整测试会话"""
    session_id: str = field(
        default_factory=lambda: datetime.now().strftime("%Y%m%d_%H%M%S")
    )
    agent: str = "xiaoyi"
    rounds: list = field(default_factory=list)
    start_time: str = field(default_factory=lambda: datetime.now().isoformat())
    end_time: str = ""
