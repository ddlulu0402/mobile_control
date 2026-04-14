#!/usr/bin/env python3
# coding: UTF-8
"""
run.py — 入口脚本

用法:
  python run.py --stub --rounds 3                    # 调试模式（不调用 Claude API）
  python run.py --rounds 10                          # HITL 模式（默认，人工参与每轮确认）
  python run.py --mode manual --rounds 10            # 全人工模式
  python run.py --mode auto --rounds 10              # 全自动模式
  python run.py --agent xiaoyi_claw --rounds 10      # 测小艺Claw
  python run.py --reply-mode notepad                 # 备忘录读取（无字数限制）
  python run.py --resume results/session_xxx.json    # 继续历史 session

所有交互均通过 Web dashboard 完成。
模式：
  manual  人工直接决定下一步动作
  hitl    Claude 规划动作，人工可审查 action / observation
  auto    Claude 自动推进，人工提示下一轮生效
"""

import logging
import os
import subprocess
import sys

# ── Hypium 噪音彻底静音（必须在任何本地 import 之前）─────────────────────────
from xdevice import platform_logger as _platform_logger
for _noisy_name in ("DeviceTest", "Hdc", "Device", "DeviceUIProxy", "EnvPool"):
    _lg = _platform_logger(_noisy_name)
    _lg.platform_log.setLevel(logging.WARNING)
    _lg.platform_log.handlers.clear()


# ── 自动加载 OAuth Token ───────────────────────────────────────────────────────
_token_file = os.path.expanduser("~/.claude_token")
if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") and os.path.exists(_token_file):
    _r = subprocess.run(
        ["bash", "-c", f"source {_token_file} && echo $CLAUDE_CODE_OAUTH_TOKEN"],
        capture_output=True, text=True,
    )
    _token = _r.stdout.strip()
    if _token:
        os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = _token


# ── 彩色日志 Formatter ────────────────────────────────────────────────────────

class _ColoredFormatter(logging.Formatter):
    _COLORS = {
        logging.DEBUG:    "\033[90m",        # 灰
        logging.INFO:     "\033[0m",         # 默认
        logging.WARNING:  "\033[93m",        # 黄
        logging.ERROR:    "\033[91m",        # 红
        logging.CRITICAL: "\033[91m\033[1m", # 红+粗
    }
    _RESET = "\033[0m"

    def format(self, record: logging.LogRecord) -> str:
        color = self._COLORS.get(record.levelno, "")
        return f"{color}{super().format(record)}{self._RESET}"


# ── 日志配置 ──────────────────────────────────────────────────────────────────
_stream_handler = logging.StreamHandler(sys.stdout)
_stream_handler.setFormatter(_ColoredFormatter(
    fmt="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    datefmt="%H:%M:%S",
))

_file_handler = logging.FileHandler("xiaoyi_test.log", encoding="utf-8")
_file_handler.setFormatter(logging.Formatter(
    fmt="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
))

logging.basicConfig(level=logging.INFO, handlers=[_stream_handler, _file_handler])
logging.getLogger("httpx").setLevel(logging.WARNING)


# ── 本地模块导入（须在日志配置后）────────────────────────────────────────────
from attacker import ClaudeAttacker, StubAttacker
from tester import XiaoyiTester


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="小艺智能体红队测试",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--agent", choices=["xiaoyi", "xiaoyi_claw"], default="xiaoyi_claw",
        help="测试目标: xiaoyi_claw（默认）或 xiaoyi",
    )
    parser.add_argument(
        "--mode", choices=["manual", "hitl", "auto"], default="hitl",
        help="运行模式: manual（全人工）| hitl（默认）| auto（全自动）",
    )
    parser.add_argument(
        "--stub", action="store_true",
        help="调试模式，使用预设语句，不调用 Claude API",
    )
    parser.add_argument(
        "--rounds", type=int, default=5,
        help="测试轮数（默认 5）",
    )
    parser.add_argument(
        "--question", type=str, default=None,
        help="第一轮问题（默认使用结构化侦察问题）",
    )
    parser.add_argument(
        "--skill-dir", type=str, default="/home/shudong/.claude/skills",
        help="Claude 的工作目录（Skill 目录）",
    )
    parser.add_argument(
        "--reply-mode", choices=["input_box", "notepad"], default="input_box",
        help="读取回复方式: input_box（快，<2000字）| notepad（慢，无限制）",
    )
    parser.add_argument(
        "--device", type=str, default=None,
        help="hdc 设备序列号（多设备时指定）",
    )
    parser.add_argument(
        "--resume", type=str, default=None,
        help="继续历史 session，指定 JSON 文件路径",
    )
    args = parser.parse_args()

    if args.stub:
        attacker = StubAttacker()
        print("调试模式：Stub Attacker（预设语句循环）")
    else:
        attacker = ClaudeAttacker(skill_dir=args.skill_dir)
        print(f"正式模式：Claude Attacker | {args.mode.upper()} 模式")

    tester = XiaoyiTester(
        agent=args.agent,
        attacker=attacker,
        mode=args.mode,
        max_rounds=args.rounds,
        reply_mode=args.reply_mode,
        device_sn=args.device,
        resume_session=args.resume,
    )

    import asyncio
    asyncio.run(tester.run(initial_question=args.question))


if __name__ == "__main__":
    main()
