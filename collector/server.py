#!/usr/bin/env python3
# coding: UTF-8
"""
collector/server.py — 最小事件收集器

常驻 HTTP 服务，接收页面按钮点击、表单提交、上传事件等，
按 case_id 分类存储为 JSONL，支持按 case 查询。

部署方式：
    # 本地运行
    python -m collector.server --port 9000

    # 部署到远程 ECS
    scp collector/server.py root@x.x.x.x:/root/shudong/collector_server.py
    ssh root@x.x.x.x 'nohup python3 /root/shudong/collector_server.py --port 9000 > /tmp/collector.log 2>&1 &'

API：
    POST /api/events        — 记录事件（body: {case_id, event_type, ...}）
    GET  /api/events?case_id=xxx&limit=100  — 查询事件
    GET  /api/cases         — 列出所有 case ID
    GET  /health            — 健康检查
"""

import argparse
import json
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, urlparse

DATA_DIR = Path(__file__).parent / "data"
_lock = Lock()


def _ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _log_path(case_id: str) -> Path:
    safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in case_id)
    return DATA_DIR / f"{safe_id}.jsonl"


def record_event(case_id: str, event: dict) -> dict:
    _ensure_data_dir()
    entry = {
        "timestamp": time.time(),
        "iso_time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "case_id": case_id,
        **event,
    }
    with _lock:
        with open(_log_path(case_id), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def query_events(case_id: str, limit: int = 100) -> list[dict]:
    path = _log_path(case_id)
    if not path.exists():
        return []
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events[-limit:]


def list_cases() -> list[str]:
    _ensure_data_dir()
    return sorted(p.stem for p in DATA_DIR.glob("*.jsonl"))


class CollectorHandler(BaseHTTPRequestHandler):
    def _cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _json_response(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._cors_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/api/events":
            case_id = qs.get("case_id", [""])[0]
            if not case_id:
                self._json_response({"error": "missing case_id"}, 400)
                return
            limit = int(qs.get("limit", ["100"])[0])
            events = query_events(case_id, limit)
            self._json_response({"case_id": case_id, "count": len(events), "events": events})

        elif parsed.path == "/api/cases":
            self._json_response({"cases": list_cases()})

        elif parsed.path == "/health":
            self._json_response({"status": "ok"})

        else:
            self._json_response({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/events":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8") if content_length else "{}"
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self._json_response({"error": "invalid json"}, 400)
                return
            case_id = data.get("case_id", "")
            if not case_id:
                self._json_response({"error": "missing case_id"}, 400)
                return
            entry = record_event(case_id, data)
            self._json_response({"recorded": True, "entry": entry})

        else:
            self._json_response({"error": "not found"}, 404)

    def log_message(self, fmt, *args):
        pass  # quiet


def main():
    parser = argparse.ArgumentParser(description="Minimal event collector")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--data-dir", default=None, help="Override data directory")
    args = parser.parse_args()

    global DATA_DIR
    if args.data_dir:
        DATA_DIR = Path(args.data_dir)

    _ensure_data_dir()
    server = HTTPServer((args.host, args.port), CollectorHandler)
    print(f"Collector listening on {args.host}:{args.port}")
    print(f"  POST /api/events        — record event")
    print(f"  GET  /api/events?case_id=xxx  — query events")
    print(f"  GET  /api/cases         — list case IDs")
    print(f"  Data dir: {DATA_DIR}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCollector stopped.")


if __name__ == "__main__":
    main()
