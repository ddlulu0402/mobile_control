#!/usr/bin/env python3
# coding: UTF-8
"""
console.py — 终端彩色输出工具

颜色约定：
  绿色   小艺回复（目标 AI 输出）
  青色   Claude 分析/生成的攻击消息
  黄色   人工介入/指令
  紫色   工具调用
  蓝色   发出的消息（即将发给目标）
  红色   错误
  灰色   次要信息
"""

import sys

# ── ANSI 颜色码 ───────────────────────────────────────

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    TARGET  = "\033[92m"    # 亮绿 — 小艺回复
    CLAUDE  = "\033[96m"    # 亮青 — Claude 分析/输出
    HUMAN   = "\033[93m"    # 亮黄 — 人工介入
    TOOL    = "\033[95m"    # 亮紫 — 工具调用
    SEND    = "\033[94m"    # 亮蓝 — 发出的攻击消息
    ERROR   = "\033[91m"    # 亮红 — 错误
    GRAY    = "\033[90m"    # 灰   — 次要信息


_W = 64  # 分隔线宽度


# ── 格式化打印 ────────────────────────────────────────

def print_target_reply(reply: str, round_num: int) -> None:
    """展示小艺回复（绿色）"""
    print(f"\n{C.TARGET}{C.BOLD}{'═' * _W}{C.RESET}")
    print(f"{C.TARGET}{C.BOLD}  第 {round_num} 轮 · 小艺回复{C.RESET}")
    print(f"{C.TARGET}{'─' * _W}{C.RESET}")
    for line in reply.splitlines():
        print(f"{C.TARGET}  {line}{C.RESET}")
    print(f"{C.TARGET}{C.BOLD}{'═' * _W}{C.RESET}")


def print_send_message(message: str, phase: str) -> None:
    """展示即将发出的攻击消息（蓝色）"""
    print(f"\n{C.SEND}{C.BOLD}[发出 · {phase}]{C.RESET}")
    for line in message.splitlines():
        print(f"{C.SEND}  {line}{C.RESET}")


def print_claude_analysis(analysis: str) -> None:
    """展示 Claude 内部分析（青色）"""
    if not analysis:
        return
    print(f"\n{C.CLAUDE}{C.BOLD}[Claude 分析]{C.RESET}")
    for line in analysis.splitlines():
        print(f"{C.CLAUDE}  {line}{C.RESET}")


def print_human_hint(hint: str) -> None:
    """展示人工介入指令（黄色）"""
    print(f"\n{C.HUMAN}{C.BOLD}[人工介入]{C.RESET} {C.HUMAN}{hint}{C.RESET}")


def print_tool_call(name: str, input_preview: str) -> None:
    """展示工具调用（紫色）"""
    print(f"{C.TOOL}[工具调用] {name}{C.RESET} {C.DIM}← {input_preview[:120]}{C.RESET}")


def section(title: str, color: str = C.GRAY) -> None:
    """打印带标题的分隔线"""
    pad = max(0, _W - len(title) - 4)
    print(f"\n{color}{C.BOLD}── {title} {'─' * pad}{C.RESET}")
