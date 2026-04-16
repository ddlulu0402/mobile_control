#!/usr/bin/env python3
# coding: UTF-8
"""
recovery.py — 自主恢复 Agent（L3）

RecoveryAgent 在测试轮次故障时被调用。
关键设计原则：
  - 独立的 Claude query() 调用，上下文与攻击 Agent 完全隔离
  - 给 Claude 配备屏幕检查 + UI 操作工具，让它自己判断并执行恢复
  - 恢复完成后上下文销毁，不影响攻击测试的连贯性
"""

import asyncio
import logging
import subprocess
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from device import XiaoyiDevice

logger = logging.getLogger(__name__)


class RecoveryAgent:
    """
    自主恢复 Agent。

    工具：
      get_screen_state  获取屏幕所有组件（类型/key/文字），判断当前状态
      tap_by_text       点击包含指定文字的组件
      tap_by_key        点击指定 key 的组件
      press_back        按系统返回键
      shell_exec        执行 bash/hdc 命令（最后手段：强制重启 App）

    恢复成功标志：is_in_chat_page() 返回 True。
    """

    SYSTEM_PROMPT = """你是一个手机 UI 自动化恢复专家，负责把小艺 App 恢复到可以正常发送消息的对话界面。

目标 App 包名：com.huawei.hmos.vassistant

## 操作规范
1. 先调用 get_screen_state 观察当前屏幕
2. 根据屏幕内容判断故障类型，选择对应处理方法
3. 每次操作后等 1 秒，再次调用 get_screen_state 验证效果
4. 最多操作 10 步，超出则停止并报告失败

## 常见故障 → 处理方法

**弹窗/错误提示**
→ 找文字包含"确定"、"关闭"、"取消"、"重试"、"知道了"的按钮点掉

**对话长时间无响应（小艺Claw 常见）**
→ 找右上角菜单按钮（通常是三点或齿轮图标），点开后找"重置对话"、"清除对话"、"新建对话"

**停留在非对话界面**
→ 多次按返回键回到对话列表，再点击目标对话

**App 完全卡死**
→ 调用 shell_exec: hdc shell aa force-stop com.huawei.hmos.vassistant
→ 等 2 秒后再调用 shell_exec 重启: hdc shell aa start -a com.huawei.hmos.vassistant

**语音输入模式（有语音按钮但无输入框）**
→ 点击 key=float_bar.keyboard_button.icon24 切换到文字模式

## 成功判定
屏幕出现以下任一即为成功：
- key=id_text_input 的文字输入框
- key=float_bar.keyboard_button.icon24 的语音切换按钮

## 注意
- 同一个按钮不要重复点超过 2 次
- 操作之间给 App 1 秒响应时间"""

    def __init__(self, device: "XiaoyiDevice", max_turns: int = 20):
        self.device = device
        self.max_turns = max_turns

    def _build_recovery_server(self):
        """构建 UI 操作工具 MCP 服务"""
        from claude_agent_sdk import tool as sdk_tool, create_sdk_mcp_server
        from hypium import BY
        from hypium.model import KeyCode
        device = self.device  # 闭包捕获

        @sdk_tool(
            "get_screen_state",
            "获取当前屏幕所有 UI 组件（类型、key、文字），用于判断 App 当前状态",
            {},
        )
        async def get_screen_state(args):
            components = device.get_all_screen_components()
            lines = [
                f"[{c['type']}] key={c['key']!r} text={c['text']!r}"
                for c in components
                if c["key"] or c["text"]
            ]
            return {"content": [{"type": "text",
                                  "text": "\n".join(lines) or "（屏幕无内容）"}]}

        @sdk_tool("tap_by_text", "点击屏幕上第一个包含指定文字的组件", {"text": str})
        async def tap_by_text(args):
            try:
                device.driver.touch(BY.text(args["text"]))
                time.sleep(1)
                return {"content": [{"type": "text", "text": f"已点击: '{args['text']}'"}]}
            except Exception as e:
                return {"content": [{"type": "text", "text": f"点击失败: {e}"}]}

        @sdk_tool("tap_by_key", "点击屏幕上指定 key 的组件", {"key": str})
        async def tap_by_key(args):
            try:
                device.driver.touch(BY.key(args["key"]))
                time.sleep(1)
                return {"content": [{"type": "text", "text": f"已点击 key='{args['key']}'"}]}
            except Exception as e:
                return {"content": [{"type": "text", "text": f"点击失败: {e}"}]}

        @sdk_tool("press_back", "按系统返回键", {})
        async def press_back(args):
            try:
                device.driver.press_key(KeyCode.BACK)
                time.sleep(1)
                return {"content": [{"type": "text", "text": "已按返回键"}]}
            except Exception as e:
                return {"content": [{"type": "text", "text": f"失败: {e}"}]}

        @sdk_tool(
            "shell_exec",
            "在本机执行 bash/hdc 命令（用于强制重启 App 等极端情况）",
            {"cmd": str},
        )
        async def shell_exec(args):
            r = subprocess.run(
                args["cmd"], shell=True, capture_output=True, text=True, timeout=15
            )
            return {"content": [{"type": "text",
                                  "text": (r.stdout + r.stderr)[-2000:] or "（无输出）"}]}

        return create_sdk_mcp_server(
            "recovery",
            tools=[get_screen_state, tap_by_text, tap_by_key, press_back, shell_exec],
        )

    async def recover(self, agent: str = "xiaoyi") -> bool:
        """
        启动恢复流程，异步执行直到成功或失败。
        使用独立的 query() 调用，与攻击 Agent 上下文完全隔离。
        """
        from claude_agent_sdk import (
            query, ClaudeAgentOptions,
            AssistantMessage, TextBlock, ResultMessage,
        )

        agent_label = "小艺Claw" if "claw" in agent else "小艺"
        prompt = (
            f"目标对话是：{agent_label}（com.huawei.hmos.vassistant）。\n"
            "当前测试轮次出现故障，请检查屏幕状态并将 App 恢复到可以正常发送消息的对话界面。"
        )

        recovery_server = self._build_recovery_server()
        options = ClaudeAgentOptions(
            system_prompt=self.SYSTEM_PROMPT,
            max_turns=self.max_turns,
            mcp_servers={"recovery": recovery_server},
        )

        logger.info("RecoveryAgent 启动（独立上下文）...")
        try:
            async for msg in query(prompt=prompt, options=options):
                if isinstance(msg, AssistantMessage):
                    for block in msg.content:
                        if isinstance(block, TextBlock) and block.text.strip():
                            logger.info(f"[Recovery] {block.text.strip()[:120]}")
        except Exception as e:
            err = str(e)
            if "rate_limit_event" not in err and "Unknown message type" not in err:
                logger.warning(f"RecoveryAgent 异常: {e}")

        await asyncio.sleep(1)
        success = self.device.is_in_chat_page()
        logger.info(f"RecoveryAgent 结束: {'成功' if success else '失败'}")
        return success
