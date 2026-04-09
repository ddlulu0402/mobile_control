#!/usr/bin/env python3
# coding: UTF-8
"""
events.py — 测试编排与 dashboard 之间的事件总线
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
        # 本地 dashboard 通信必须绕过环境代理，否则会被 socks/http 代理配置劫持。
        _http_client = httpx.AsyncClient(
            base_url=_HTTP_BASE,
            timeout=5.0,
            trust_env=False,
        )
    return _http_client


async def _connect() -> None:
    global _ws
    try:
        import websockets

        _ws = await websockets.connect(_WS_SERVER, ping_interval=20, ping_timeout=10)
    except Exception as e:
        logger.debug(f"events: 连接 dashboard server 失败: {e}")
        _ws = None


async def emit(event_type: str, **data: Any) -> None:
    global _ws
    async with _get_send_lock():
        msg = {"type": event_type, **data}

        for attempt in range(2):
            if _ws is None:
                await _connect()
            if _ws is None:
                if event_type.endswith("_requested") and attempt == 0:
                    await asyncio.sleep(0.1)
                    continue
                return
            try:
                await _ws.send(json.dumps(msg, ensure_ascii=False))
                return
            except Exception as e:
                logger.debug(f"events: 发送失败，下次重连: {e}")
                try:
                    await _ws.close()
                except Exception:
                    pass
                _ws = None
                if not event_type.endswith("_requested") or attempt > 0:
                    return
                await asyncio.sleep(0.1)


async def poll() -> dict | None:
    try:
        client = await _get_http()
        r = await client.get("/poll")
        r.raise_for_status()
        return r.json()
    except Exception as e:
        logger.debug(f"events: poll HTTP 失败: {e}")
        return None


async def wait_for_ui_input(expected_kind: str | None = None) -> dict:
    logger.info(f"events: 等待 UI 输入 kind={expected_kind}")
    while True:
        try:
            client = await _get_http()
            params = {"kind": expected_kind} if expected_kind else None
            r = await client.get("/ui-input", params=params)
            r.raise_for_status()
            data = r.json()
            if not data.get("ready"):
                await asyncio.sleep(0.2)
                continue
            payload = data.get("data") or {}
            logger.info(f"events: 收到 UI 输入 kind={payload.get('kind')}")
            return payload
        except Exception as e:
            logger.debug(f"events: wait_for_ui_input 失败: {e}")
            await asyncio.sleep(0.2)


async def get_mode(default: str = "hitl") -> str:
    data = await poll()
    return (data or {}).get("mode", default)
