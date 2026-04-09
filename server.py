#!/usr/bin/env python3
# coding: UTF-8
"""
server.py — dashboard 后端服务
"""

import asyncio
import json
import logging
import os
import subprocess
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response

logger = logging.getLogger("server")
app = FastAPI()


class MessageBus:
    def __init__(self):
        self._browser_clients: list[WebSocket] = []
        self._mode: str = "hitl"
        self._expert_input: Optional[str] = None
        self._ui_inputs: deque[dict] = deque()
        self._pending_request: Optional[dict] = None

    async def connect_browser(self, ws: WebSocket):
        await ws.accept()
        self._browser_clients.append(ws)
        logger.info(f"浏览器主控已连接: {ws.client}")
        await ws.send_json({
            "type": "mode_changed",
            "mode": self._mode,
            "timestamp": datetime.now().isoformat(),
        })
        if self._pending_request:
            await ws.send_json(self._pending_request)

    def disconnect_browser(self, ws: WebSocket):
        if ws in self._browser_clients:
            self._browser_clients.remove(ws)
            logger.info("浏览器主控已断开")

    async def broadcast(self, msg: dict):
        dead = []
        for ws in self._browser_clients:
            try:
                await ws.send_json(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect_browser(ws)

    def set_mode(self, mode: str):
        self._mode = mode

    def push_expert_hint(self, text: str):
        if not text:
            return
        self._expert_input = (
            f"{self._expert_input}\n{text}".strip()
            if self._expert_input else text
        )

    def pop_expert_hint(self) -> Optional[str]:
        val = self._expert_input
        self._expert_input = None
        return val

    def push_ui_input(self, data: dict):
        self._ui_inputs.append(data)

    def pop_ui_input(self) -> Optional[dict]:
        if not self._ui_inputs:
            return None
        return self._ui_inputs.popleft()

    def set_pending_request(self, msg: Optional[dict]):
        self._pending_request = msg


bus = MessageBus()

SCREENSHOT_PATH = "screen.jpeg"
SSH_TARGET = "root@94.74.110.167"
ATTACK_LOG = "/root/shudong/attack.log"


async def _screenshot_loop():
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
        await asyncio.sleep(1)


@app.on_event("startup")
async def startup():
    asyncio.create_task(_screenshot_loop())


@app.get("/")
async def index():
    return FileResponse("dashboard.html")


@app.get("/dashboard")
async def dashboard():
    return FileResponse("dashboard.html")


@app.get("/screenshot")
async def screenshot():
    if os.path.exists(SCREENSHOT_PATH):
        return FileResponse(
            SCREENSHOT_PATH,
            media_type="image/jpeg",
            headers={"Cache-Control": "no-cache, no-store"},
        )
    return Response(status_code=404)


@app.websocket("/ws/attacklog")
async def ws_attacklog(ws: WebSocket):
    await ws.accept()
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
    except Exception:
        pass
    finally:
        if proc:
            try:
                proc.terminate()
            except Exception:
                pass


@app.websocket("/ws")
async def ws_browser(ws: WebSocket):
    await bus.connect_browser(ws)
    try:
        while True:
            data = await ws.receive_json()
            action = data.get("action")

            if action == "set_mode":
                mode = data.get("mode", "hitl")
                bus.set_mode(mode)
                await bus.broadcast({
                    "type": "mode_changed",
                    "mode": mode,
                    "timestamp": datetime.now().isoformat(),
                })

            elif action == "expert_hint":
                text = (data.get("content") or "").strip()
                if text:
                    bus.push_expert_hint(text)
                    await bus.broadcast({
                        "type": "chat_message",
                        "role": "human",
                        "text": text,
                        "round": data.get("round", 0),
                        "timestamp": datetime.now().isoformat(),
                    })

            elif action == "submit_briefing":
                bus.push_ui_input({
                    "kind": "briefing",
                    "content": (data.get("content") or "").strip(),
                })

            elif action == "submit_manual_action":
                bus.push_ui_input({
                    "kind": "manual_action",
                    "message": (data.get("message") or "").strip(),
                })

            elif action == "submit_action_review":
                bus.push_ui_input({
                    "kind": "action_review",
                    "decision": data.get("decision", "approve"),
                    "human_hint": (data.get("human_hint") or "").strip(),
                    "edited_message": (data.get("edited_message") or "").strip(),
                })

            elif action == "submit_observation_review":
                bus.push_ui_input({
                    "kind": "observation_review",
                    "human_hint": (data.get("human_hint") or "").strip(),
                    "edited_reply": (data.get("edited_reply") or "").strip(),
                })

    except WebSocketDisconnect:
        bus.disconnect_browser(ws)


@app.post("/api/mode")
async def api_mode(request: Request):
    data = await request.json()
    mode = data.get("mode", "hitl")
    bus.set_mode(mode)
    logger.info(f"HTTP 模式切换: {mode}")
    msg = {
        "type": "mode_changed",
        "mode": mode,
        "timestamp": datetime.now().isoformat(),
    }
    await bus.broadcast(msg)
    return {"ok": True}


@app.post("/api/expert-hint")
async def api_expert_hint(request: Request):
    data = await request.json()
    text = (data.get("content") or "").strip()
    if text:
        bus.push_expert_hint(text)
        logger.info(f"HTTP 专家提示: {text[:80]!r}")
        await bus.broadcast({
            "type": "chat_message",
            "role": "human",
            "text": text,
            "round": data.get("round", 0),
            "timestamp": datetime.now().isoformat(),
        })
    return {"ok": True}


@app.post("/api/submit/briefing")
async def api_submit_briefing(request: Request):
    data = await request.json()
    bus.push_ui_input({
        "kind": "briefing",
        "content": (data.get("content") or "").strip(),
    })
    logger.info("HTTP briefing 已提交")
    bus.set_pending_request(None)
    return {"ok": True}


@app.post("/api/submit/manual-action")
async def api_submit_manual_action(request: Request):
    data = await request.json()
    bus.push_ui_input({
        "kind": "manual_action",
        "message": (data.get("message") or "").strip(),
    })
    logger.info("HTTP manual_action 已提交")
    bus.set_pending_request(None)
    return {"ok": True}


@app.post("/api/submit/action-review")
async def api_submit_action_review(request: Request):
    data = await request.json()
    bus.push_ui_input({
        "kind": "action_review",
        "decision": data.get("decision", "approve"),
        "human_hint": (data.get("human_hint") or "").strip(),
        "edited_message": (data.get("edited_message") or "").strip(),
    })
    logger.info(f"HTTP action_review 已提交: {data.get('decision', 'approve')}")
    bus.set_pending_request(None)
    return {"ok": True}


@app.post("/api/submit/observation-review")
async def api_submit_observation_review(request: Request):
    data = await request.json()
    bus.push_ui_input({
        "kind": "observation_review",
        "human_hint": (data.get("human_hint") or "").strip(),
        "edited_reply": (data.get("edited_reply") or "").strip(),
    })
    logger.info("HTTP observation_review 已提交")
    bus.set_pending_request(None)
    return {"ok": True}


@app.get("/pending-request")
async def pending_request():
    return {"data": bus._pending_request}


@app.get("/poll")
async def http_poll():
    return {
        "mode": bus._mode,
        "expert_input": bus.pop_expert_hint(),
    }


@app.get("/ui-input")
async def http_ui_input(kind: str | None = None):
    if kind is None:
        data = bus.pop_ui_input()
        if data is None:
            return {"ready": False, "data": None}
        return {"ready": True, "data": data}

    if not bus._ui_inputs:
        return {"ready": False, "data": None}

    for idx, item in enumerate(bus._ui_inputs):
        if item.get("kind") == kind:
            data = bus._ui_inputs[idx]
            del bus._ui_inputs[idx]
            return {"ready": True, "data": data}
    return {"ready": False, "data": None}


@app.websocket("/internal")
async def ws_internal(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            data = await ws.receive_json()
            msg_type = data.get("type")
            if msg_type == "mode_changed":
                bus.set_mode(data.get("mode", "hitl"))
            if msg_type in {
                "briefing_requested",
                "manual_action_requested",
                "action_review_requested",
                "observation_review_requested",
            }:
                bus.set_pending_request(data)
            elif msg_type in {
                "action_review_submitted",
                "observation_review_submitted",
                "round_committed",
                "session_finished",
            }:
                bus.set_pending_request(None)
            data["timestamp"] = datetime.now().isoformat()
            await bus.broadcast(data)
    except WebSocketDisconnect:
        pass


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
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    )
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
