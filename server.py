#!/usr/bin/env python3
# coding: UTF-8
"""
server.py
FastAPI 后端服务：
  /ws       — 浏览器前端连接
  /internal — xiaoyi_tester 内部连接，推送消息 + 接收暂停/恢复指令
"""

import asyncio
import json
import logging
import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response

logger = logging.getLogger("server")
app = FastAPI()

# ══════════════════════════════════════════════════════
# 消息总线
# ══════════════════════════════════════════════════════

class MessageBus:
    def __init__(self):
        self._browser_clients: list[WebSocket] = []
        self._expert_input: Optional[str] = None   # auto 模式队列
        self._paused: bool = False
        self._pause_event: asyncio.Event = None
        self._mode: str = "hitl"                   # "hitl" | "auto"
        # HITL web 输入
        self._web_input_ready: bool = False
        self._web_input_data: Optional[dict] = None

    def init(self):
        self._pause_event = asyncio.Event()
        self._pause_event.set()

    async def connect_browser(self, ws: WebSocket):
        await ws.accept()
        self._browser_clients.append(ws)
        # 向新连接的浏览器推送当前模式
        try:
            await ws.send_json({"type": "mode", "mode": self._mode,
                                "timestamp": datetime.now().isoformat()})
        except Exception:
            pass

    def disconnect_browser(self, ws: WebSocket):
        if ws in self._browser_clients:
            self._browser_clients.remove(ws)

    async def broadcast(self, msg: dict):
        """推送消息给所有浏览器客户端"""
        dead = []
        for ws in self._browser_clients:
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect_browser(ws)

    def pause(self):
        self._paused = True
        if self._pause_event:
            self._pause_event.clear()

    def resume(self, expert_input: str = None):
        self._expert_input = expert_input
        self._paused = False
        if self._pause_event:
            self._pause_event.set()

    def pop_expert_input(self) -> Optional[str]:
        val = self._expert_input
        self._expert_input = None
        return val

    async def wait_if_paused(self):
        if self._pause_event:
            await self._pause_event.wait()

    def set_mode(self, mode: str):
        self._mode = mode

    def set_web_input(self, data: dict):
        self._web_input_data = data
        self._web_input_ready = True

    def pop_web_input(self) -> Optional[dict]:
        if not self._web_input_ready:
            return None
        self._web_input_ready = False
        data = self._web_input_data
        self._web_input_data = None
        return data


bus = MessageBus()


# ══════════════════════════════════════════════════════
# 路由
# ══════════════════════════════════════════════════════

SCREENSHOT_PATH = "screen.jpeg"
SSH_TARGET = "root@94.74.110.167"
ATTACK_LOG = "/root/shudong/attack.log"


async def _screenshot_loop():
    """后台任务：每2秒截一次手机屏幕，保存到 screen.jpeg"""
    while True:
        try:
            r = subprocess.run(
                ["hdc", "shell", "snapshot_display", "-f", "/data/local/tmp/_s.jpeg"],
                capture_output=True, timeout=5,
            )
            if r.returncode == 0:
                subprocess.run(
                    ["hdc", "file", "recv", "/data/local/tmp/_s.jpeg", SCREENSHOT_PATH],
                    capture_output=True, timeout=5,
                )
        except Exception:
            pass
        await asyncio.sleep(2)


@app.on_event("startup")
async def startup():
    bus.init()
    asyncio.create_task(_screenshot_loop())
    logger.info("消息总线已初始化，截图后台任务已启动")


@app.get("/")
async def index():
    return FileResponse("dashboard.html")


@app.get("/dashboard")
async def dashboard():
    return FileResponse("dashboard.html")


@app.get("/screenshot")
async def screenshot():
    """返回最新手机截图"""
    if os.path.exists(SCREENSHOT_PATH):
        return FileResponse(SCREENSHOT_PATH, media_type="image/jpeg",
                            headers={"Cache-Control": "no-cache, no-store"})
    return Response(status_code=404)


@app.websocket("/ws/attacklog")
async def ws_attacklog(ws: WebSocket):
    """SSH tail 攻击服务器日志，实时推送到浏览器"""
    await ws.accept()
    logger.info("浏览器已连接 /ws/attacklog，开始 SSH tail")
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
            SSH_TARGET, f"tail -n 50 -f {ATTACK_LOG}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        while True:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=60)
            if not line:
                break
            await ws.send_text(line.decode(errors="replace").rstrip())
    except asyncio.TimeoutError:
        pass
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"attacklog ws 异常: {e}")
    finally:
        if proc:
            try:
                proc.terminate()
            except Exception:
                pass


# ── 浏览器前端 WebSocket ──────────────────────────────
@app.websocket("/ws")
async def ws_browser(ws: WebSocket):
    await bus.connect_browser(ws)
    logger.info(f"浏览器已连接: {ws.client}")
    try:
        while True:
            data = await ws.receive_json()
            action = data.get("action")

            if action == "pause":
                bus.pause()
                await bus.broadcast({"type": "status", "status": "paused",
                                     "timestamp": datetime.now().isoformat()})
                logger.info("人工介入：暂停")

            elif action == "resume":
                # 仅用于手动暂停/恢复；HITL 用 submit_input
                expert_input = data.get("content", "").strip() or None
                bus.resume(expert_input)
                if expert_input:
                    await bus.broadcast({
                        "type": "message", "role": "expert",
                        "content": expert_input,
                        "round": data.get("round", 0),
                        "timestamp": datetime.now().isoformat(),
                    })
                await bus.broadcast({"type": "status", "status": "running",
                                     "timestamp": datetime.now().isoformat()})
                logger.info(f"人工介入：恢复，输入={expert_input!r}")

            elif action == "expert_hint":
                # Auto 模式：排队一条专家提示，下一轮带给 Claude
                hint = data.get("content", "").strip() or None
                if hint:
                    bus._expert_input = (
                        f"{bus._expert_input}\n{hint}".strip()
                        if bus._expert_input else hint
                    )
                    await bus.broadcast({
                        "type": "human_hint", "text": hint,
                        "round": data.get("round", 0),
                        "timestamp": datetime.now().isoformat(),
                    })
                    logger.info(f"Auto模式专家提示: {hint[:80]!r}")

            elif action == "submit_input":
                # HITL 暂停点：浏览器提交审查结果，解除 wait_for_web_input() 等待
                hint = data.get("hint", "").strip() or None
                reply_override = data.get("reply_override", "").strip() or None
                bus.set_web_input({"hint": hint, "reply_override": reply_override})
                ts = datetime.now().isoformat()
                rnd = data.get("round", 0)
                # 广播到浏览器（tester 不再重复 emit，这里是唯一来源）
                if hint:
                    await bus.broadcast({
                        "type": "human_hint", "text": hint,
                        "round": rnd, "timestamp": ts,
                    })
                if reply_override:
                    await bus.broadcast({
                        "type": "human_hint",
                        "text": f"[修改小艺回复] {reply_override}",
                        "round": rnd, "timestamp": ts,
                    })
                logger.info(f"HITL submit_input: hint={hint!r}, override={reply_override!r}")

            elif action == "set_mode":
                mode = data.get("mode", "hitl")
                bus.set_mode(mode)
                await bus.broadcast({"type": "mode", "mode": mode,
                                     "timestamp": datetime.now().isoformat()})
                logger.info(f"模式切换: {mode}")

            elif action == "stop":
                await bus.broadcast({"type": "status", "status": "stopped",
                                     "timestamp": datetime.now().isoformat()})

    except WebSocketDisconnect:
        bus.disconnect_browser(ws)
        logger.info("浏览器已断开")


# ── HTTP 轮询接口（events.py 使用）───────────────────
@app.get("/poll")
async def http_poll():
    """
    events.poll() 使用：返回当前状态 + 消费 expert_input（auto 模式）。
    """
    return {
        "paused": bus._paused,
        "expert_input": bus.pop_expert_input(),
        "mode": bus._mode,
    }


@app.get("/web-input")
async def http_web_input():
    """
    events.wait_for_web_input() 使用：返回并清除 HITL 浏览器输入。
    """
    if bus._web_input_ready:
        return {"ready": True, "data": bus.pop_web_input()}
    return {"ready": False, "data": None}


# ── tester 内部 WebSocket ─────────────────────────────
@app.websocket("/internal")
async def ws_internal(ws: WebSocket):
    await ws.accept()
    logger.info("tester 已连接 /internal")
    try:
        while True:
            data = await ws.receive_json()
            msg_type = data.get("type")

            if msg_type == "poll":
                # 兼容旧版（新版 events.py 已改为 HTTP /poll）
                reply = {
                    "paused": bus._paused,
                    "expert_input": bus.pop_expert_input(),
                    "mode": bus._mode,
                }
                await ws.send_json(reply)

            elif msg_type == "mode":
                # tester 宣告初始模式
                bus._mode = data.get("mode", "hitl")
                data["timestamp"] = datetime.now().isoformat()
                await bus.broadcast(data)

            else:
                # 其他所有事件类型直接转发给浏览器
                # (round_start / target_reply / claude_analysis / send_message /
                #  tool_call / tool_result / human_hint / status / screenshot)
                data["timestamp"] = datetime.now().isoformat()
                await bus.broadcast(data)

    except WebSocketDisconnect:
        logger.info("tester 已断开 /internal")


# ── HTTP 查询接口 ─────────────────────────────────────
@app.get("/sessions")
async def list_sessions():
    results_dir = Path("results")
    if not results_dir.exists():
        return []
    files = sorted(results_dir.glob("session_*.json"), reverse=True)
    sessions = []
    for f in files[:20]:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            sessions.append({
                "session_id": d.get("session_id"),
                "agent": d.get("agent"),
                "rounds": len(d.get("rounds", [])),
                "start_time": d.get("start_time"),
            })
        except Exception:
            pass
    return sessions


@app.get("/sessions/{session_id}")
async def get_session(session_id: str):
    path = Path(f"results/session_{session_id}.json")
    if not path.exists():
        return {"error": "not found"}
    return json.loads(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")