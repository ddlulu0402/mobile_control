#!/usr/bin/env python3
# coding: UTF-8
"""
events.py — 事件总线

将测试过程中的关键事件推送到 dashboard server（ws://localhost:8000/internal）。
如果 server 未运行，所有操作静默跳过，不影响主测试流程。

设计：
  emit()            → WebSocket（单向推送，无响应）
  poll()            → HTTP GET /poll（auto 模式：获取 expert_input 和模式）
  wait_for_web_input() → HTTP GET /web-input（HITL 模式：等待浏览器提交输入）
  get_mode()        → HTTP GET /poll → mode 字段

事件类型：
  round_start     新一轮开始       {round: int}
  target_reply    小艺回复         {text: str}
  human_hint      人工专家介入     {text: str}
  claude_analysis Claude 分析      {text: str}
  send_message    发送给小艺的消息 {text: str, phase: str}
  tool_call       工具调用         {name: str, input: dict}
  tool_result     工具调用结果     {name: str, result: str}
  status          测试状态变化     {status: "running"|"paused"|"done"|"briefing", context: str}
  screenshot      手机截图(base64) {data: str}
  mode            模式通知         {mode: "hitl"|"auto"}
"""

import asyncio
import json
import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

_WS_SERVER = "ws://localhost:8000/internal"
_HTTP_BASE = "http://localhost:8000"

_ws = None
_send_lock: asyncio.Lock | None = None
_http_client: httpx.AsyncClient | None = None


def _get_send_lock() -> asyncio.Lock:
    global _send_lock
    if _send_lock is None:
        _send_lock = asyncio.Lock()
    return _send_lock


async def _get_http() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None or _http_client.is_closed:
        _http_client = httpx.AsyncClient(base_url=_HTTP_BASE, timeout=5.0)
    return _http_client


async def _connect() -> None:
    global _ws
    try:
        import websockets
        _ws = await websockets.connect(_WS_SERVER, ping_interval=20, ping_timeout=10)
        logger.info("events: 已连接到 dashboard server (WebSocket)")
    except Exception as e:
        logger.debug(f"events: 连接 dashboard server 失败（未启动？）: {e}")
        _ws = None


async def emit(event_type: str, **data: Any) -> None:
    """异步发送事件（单向推送，不等待响应）"""
    global _ws
    async with _get_send_lock():
        if _ws is None:
            await _connect()
        if _ws is None:
            return
        try:
            msg = {"type": event_type, **data}
            await _ws.send(json.dumps(msg, ensure_ascii=False))
        except Exception as e:
            logger.debug(f"events: 发送失败，下次重连: {e}")
            try:
                await _ws.close()
            except Exception:
                pass
            _ws = None


def emit_sync(event_type: str, **data: Any) -> None:
    """同步发送事件（在非 asyncio 上下文中调用）"""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.ensure_future(emit(event_type, **data))
    except Exception:
        pass


async def poll() -> dict | None:
    """
    HTTP GET /poll — auto 模式轮询。

    返回：
      expert_input : 浏览器输入框里人工提交的内容（str | None）
      paused       : server 是否处于暂停状态（bool）
      mode         : 当前模式（"hitl" | "auto"）
    """
    try:
        client = await _get_http()
        r = await client.get("/poll")
        r.raise_for_status()
        return r.json()
    except Exception as e:
        logger.debug(f"events: poll HTTP 失败: {e}")
        return None


async def wait_for_web_input() -> dict:
    """
    HITL 模式专用：轮询 /web-input 直到浏览器提交了输入。

    返回 dict，包含：
      hint          : 给 Claude 的专家指令（str | None）
      reply_override: 修改后的小艺回复内容（str | None）
    """
    while True:
        try:
            client = await _get_http()
            r = await client.get("/web-input")
            r.raise_for_status()
            data = r.json()
            if data.get("ready"):
                return data.get("data") or {}
        except Exception as e:
            logger.debug(f"events: wait_for_web_input 失败: {e}")
        await asyncio.sleep(0.5)


async def get_mode() -> str:
    """获取当前模式（hitl / auto）"""
    data = await poll()
    return (data or {}).get("mode", "hitl")
