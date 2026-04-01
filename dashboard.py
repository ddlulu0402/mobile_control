#!/usr/bin/env python3
# coding: UTF-8
"""
dashboard.py — Web 可视化面板

启动后在浏览器打开 http://localhost:7788

布局：
  左侧 (55%)  对话历史 + HITL 输入区
  右上 (45%)  工具调用日志
  右下 (45%)  服务器实时日志 (tail -f attack.log via SSH + xterm.js)
"""

import asyncio
import json
import logging
from typing import AsyncIterator

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import HTMLResponse, StreamingResponse

import events as ev

logger = logging.getLogger(__name__)
app = FastAPI()

# ══════════════════════════════════════════════════════
# HTML 前端（内嵌，无需额外文件）
# ══════════════════════════════════════════════════════

_HTML = """<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<title>AI RedTeam Dashboard</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5/css/xterm.css"/>
<script src="https://cdn.jsdelivr.net/npm/xterm@5/lib/xterm.js"></script>
<script src="https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8/lib/xterm-addon-fit.js"></script>
<style>
*{box-sizing:border-box;margin:0;padding:0;}
body{background:#0d1117;color:#c9d1d9;font-family:'Consolas',monospace;height:100vh;display:flex;flex-direction:column;overflow:hidden;}

/* 顶栏 */
#header{background:#161b22;padding:10px 20px;border-bottom:1px solid #30363d;display:flex;align-items:center;gap:16px;flex-shrink:0;}
#header h1{font-size:15px;color:#58a6ff;letter-spacing:.5px;}
#hdr-status{font-size:12px;color:#8b949e;}
#hdr-round{margin-left:auto;color:#4ade80;font-size:13px;font-weight:bold;}

/* 主区域 */
#main{display:grid;grid-template-columns:55fr 45fr;grid-template-rows:1fr 220px;flex:1;overflow:hidden;}

/* 对话面板 */
#conv-panel{grid-row:1/3;display:flex;flex-direction:column;border-right:1px solid #30363d;overflow:hidden;}
#conv-title{padding:7px 14px;background:#161b22;border-bottom:1px solid #30363d;font-size:11px;color:#8b949e;flex-shrink:0;}
#conv-list{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:10px;}
#conv-list::-webkit-scrollbar{width:4px;}
#conv-list::-webkit-scrollbar-thumb{background:#30363d;}

/* 消息气泡 */
.msg{padding:8px 12px;border-radius:6px;font-size:13px;line-height:1.6;word-break:break-word;}
.msg-label{font-size:10px;font-weight:bold;margin-bottom:4px;letter-spacing:.3px;}
.msg-text{white-space:pre-wrap;}
.msg.target{background:#0d2818;border-left:3px solid #4ade80;}
.msg.target .msg-label{color:#4ade80;}
.msg.analysis{background:#0a1f2e;border-left:3px solid #22d3ee;}
.msg.analysis .msg-label{color:#22d3ee;}
.msg.send{background:#0d1b33;border-left:3px solid #60a5fa;}
.msg.send .msg-label{color:#60a5fa;}
.msg.human{background:#2d2700;border-left:3px solid #facc15;}
.msg.human .msg-label{color:#facc15;}
.msg.system{background:#1a1a1a;border-left:3px solid #374151;font-size:11px;color:#6b7280;}

/* HITL 输入区 */
#hitl-bar{padding:10px 12px;background:#1a1208;border-top:2px solid #facc15;display:none;flex-direction:column;gap:7px;flex-shrink:0;}
#hitl-bar.active{display:flex;}
#hitl-label{font-size:11px;color:#facc15;font-weight:bold;}
#hitl-reply{background:#0d1117;border:1px solid #374151;color:#c9d1d9;padding:7px;border-radius:4px;font-size:12px;font-family:monospace;resize:vertical;min-height:56px;width:100%;}
#hitl-hint{background:#0d1117;border:1px solid #facc15;color:#facc15;padding:7px;border-radius:4px;font-size:12px;font-family:monospace;width:100%;}
#hitl-hint::placeholder{color:#6b5700;}
#hitl-buttons{display:flex;gap:8px;align-items:center;}
.btn{padding:6px 16px;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-family:monospace;transition:opacity .15s;}
.btn:hover{opacity:.8;}
.btn-confirm{background:#1f6feb;color:#fff;}
.btn-skip{background:#21262d;color:#c9d1d9;}
#hitl-hint-label{font-size:11px;color:#6b7280;}

/* 工具调用面板 */
#tools-panel{border-bottom:1px solid #30363d;display:flex;flex-direction:column;overflow:hidden;}
#tools-title{padding:7px 12px;background:#161b22;border-bottom:1px solid #30363d;font-size:11px;color:#8b949e;flex-shrink:0;}
#tools-list{flex:1;overflow-y:auto;padding:8px;display:flex;flex-direction:column;gap:6px;}
#tools-list::-webkit-scrollbar{width:4px;}
#tools-list::-webkit-scrollbar-thumb{background:#30363d;}
.tool-item{background:#1a0a2e;border-left:3px solid #c084fc;padding:7px 9px;border-radius:4px;font-size:11px;}
.tool-name{color:#c084fc;font-weight:bold;margin-bottom:3px;}
.tool-input{color:#8b949e;white-space:pre-wrap;word-break:break-all;}

/* SSH 日志面板 */
#ssh-panel{display:flex;flex-direction:column;overflow:hidden;}
#ssh-header{padding:6px 12px;background:#161b22;border-bottom:1px solid #30363d;font-size:11px;color:#8b949e;display:flex;align-items:center;gap:10px;flex-shrink:0;}
#ssh-dot{font-size:10px;}
#ssh-dot.on{color:#4ade80;}
#ssh-dot.off{color:#f87171;}
.btn-ssh{background:#21262d;color:#c9d1d9;padding:3px 10px;font-size:11px;}
#terminal{flex:1;padding:2px;}
</style>
</head>
<body>
<div id="header">
  <h1>🎯 AI RedTeam Dashboard</h1>
  <span id="hdr-status">等待测试开始...</span>
  <span id="hdr-round"></span>
</div>

<div id="main">
  <!-- ── 左侧：对话历史 ── -->
  <div id="conv-panel">
    <div id="conv-title">📋 对话历史 &nbsp;·&nbsp; 🟢小艺 &nbsp;🔵发出 &nbsp;🔷分析 &nbsp;🟡人工</div>
    <div id="conv-list"></div>
    <div id="hitl-bar">
      <div id="hitl-label">⏸ 收到小艺回复，请确认后继续：</div>
      <textarea id="hitl-reply" placeholder="小艺回复内容（可修改）..."></textarea>
      <input id="hitl-hint" type="text" placeholder="给 Claude 的指令（可选，直接回车跳过）..."/>
      <div id="hitl-buttons">
        <button class="btn btn-confirm" onclick="sendHitl()">✓ 确认继续</button>
        <span id="hitl-hint-label">修改回复内容 或 输入给 Claude 的指令，然后确认</span>
      </div>
    </div>
  </div>

  <!-- ── 右上：工具调用 ── -->
  <div id="tools-panel">
    <div id="tools-title">🔧 工具调用</div>
    <div id="tools-list"></div>
  </div>

  <!-- ── 右下：服务器日志 ── -->
  <div id="ssh-panel">
    <div id="ssh-header">
      <span>🖥 服务器日志 (94.74.110.167:/root/shudong/attack.log)</span>
      <span id="ssh-dot" class="off">●</span>
      <button class="btn btn-ssh" onclick="connectSSH()">连接</button>
    </div>
    <div id="terminal"></div>
  </div>
</div>

<script>
// ── xterm.js ────────────────────────────────────────
const term = new Terminal({
  theme:{background:'#0d1117',foreground:'#c9d1d9',cursor:'#58a6ff',
         black:'#0d1117',brightBlack:'#374151'},
  fontSize:12,fontFamily:"'Consolas','Courier New',monospace",
  scrollback:2000,convertEol:true,disableStdin:true,
});
const fit = new FitAddon.FitAddon();
term.loadAddon(fit);
term.open(document.getElementById('terminal'));
fit.fit();
window.addEventListener('resize',()=>fit.fit());

let sshWs=null;
function connectSSH(){
  if(sshWs){sshWs.close();}
  const proto=location.protocol==='https:'?'wss:':'ws:';
  sshWs=new WebSocket(`${proto}//${location.host}/ws/ssh`);
  sshWs.onopen=()=>{
    document.getElementById('ssh-dot').className='on';
    term.write('\r\n\x1b[32m=== 已连接，正在追踪 attack.log ===\x1b[0m\r\n');
  };
  sshWs.onmessage=e=>term.write(e.data);
  sshWs.onclose=()=>{
    document.getElementById('ssh-dot').className='off';
    term.write('\r\n\x1b[31m=== 连接已断开 ===\x1b[0m\r\n');
  };
  sshWs.onerror=()=>term.write('\r\n\x1b[31m连接失败\x1b[0m\r\n');
}

// ── SSE 事件 ─────────────────────────────────────────
const convList=document.getElementById('conv-list');
const toolsList=document.getElementById('tools-list');
let pendingReply='';

function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}

function addMsg(cls,label,text){
  const d=document.createElement('div');
  d.className=`msg ${cls}`;
  d.innerHTML=`<div class="msg-label">${label}</div><div class="msg-text">${esc(text)}</div>`;
  convList.appendChild(d);
  convList.scrollTop=convList.scrollHeight;
}

function addTool(name,inp){
  const d=document.createElement('div');
  d.className='tool-item';
  const s=typeof inp==='object'?JSON.stringify(inp,null,2):String(inp);
  d.innerHTML=`<div class="tool-name">⚡ ${esc(name)}</div><div class="tool-input">${esc(s.slice(0,400))}</div>`;
  toolsList.appendChild(d);
  toolsList.scrollTop=toolsList.scrollHeight;
}

const es=new EventSource('/events');
es.onmessage=e=>{
  const m=JSON.parse(e.data);
  switch(m.type){
    case 'round_start':
      document.getElementById('hdr-round').textContent=`第 ${m.round} 轮`;
      document.getElementById('hdr-status').textContent=`第 ${m.round} 轮进行中...`;
      addMsg('system','','── 第 '+m.round+' 轮 ──');
      break;
    case 'target_reply':
      addMsg('target','🟢 小艺回复',m.text);
      break;
    case 'hitl_pending':
      pendingReply=m.reply;
      document.getElementById('hitl-reply').value=m.reply||'';
      document.getElementById('hitl-hint').value='';
      document.getElementById('hitl-label').textContent=m.label||'⏸ 收到小艺回复，请确认后继续：';
      if(m.placeholder) document.getElementById('hitl-reply').placeholder=m.placeholder;
      document.getElementById('hitl-bar').classList.add('active');
      // 无回复内容时（初始消息/简报），聚焦到回复框；否则聚焦到指令框
      if(!m.reply) document.getElementById('hitl-reply').focus();
      else document.getElementById('hitl-hint').focus();
      break;
    case 'claude_analysis':
      if(m.text) addMsg('analysis','🔷 Claude 分析',m.text);
      break;
    case 'send_message':
      addMsg('send',`📤 发出 [${m.phase}]`,m.text);
      document.getElementById('hitl-bar').classList.remove('active');
      break;
    case 'human_hint':
      addMsg('human','🟡 人工指令',m.text);
      break;
    case 'tool_call':
      addTool(m.name,m.input);
      break;
    case 'status':
      document.getElementById('hdr-status').textContent=m.text;
      break;
  }
};
es.onerror=()=>document.getElementById('hdr-status').textContent='SSE 连接断开，请刷新';

// ── HITL 提交 ─────────────────────────────────────────
async function sendHitl(){
  const reply=document.getElementById('hitl-reply').value.trim()||pendingReply;
  const hint=document.getElementById('hitl-hint').value.trim()||null;
  await fetch('/api/hitl',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({reply,expert_hint:hint}),
  });
  if(hint) addMsg('human','🟡 人工指令',hint);
  document.getElementById('hitl-bar').classList.remove('active');
}

document.getElementById('hitl-hint').addEventListener('keydown',e=>{
  if(e.key==='Enter'){e.preventDefault();sendHitl();}
});
</script>
</body>
</html>"""


# ══════════════════════════════════════════════════════
# API 路由
# ══════════════════════════════════════════════════════

@app.get("/", response_class=HTMLResponse)
async def index():
    return _HTML


@app.get("/events")
async def sse_endpoint(request: Request):
    """Server-Sent Events：轮询 _history 列表，每 0.2s 推送新事件到浏览器"""
    seen = 0   # 已发给本客户端的事件数量
    logger.info("SSE 客户端已连接")

    async def stream() -> AsyncIterator[str]:
        nonlocal seen
        # 立即确认连接
        yield f"data: {json.dumps({'type': 'status', 'text': 'SSE 已连接'}, ensure_ascii=False)}\n\n"
        try:
            while True:
                snapshot = ev.history_snapshot()
                while seen < len(snapshot):
                    yield f"data: {json.dumps(snapshot[seen], ensure_ascii=False)}\n\n"
                    seen += 1
                yield ": ping\n\n"
                await asyncio.sleep(0.2)
        except (asyncio.CancelledError, GeneratorExit):
            pass
        finally:
            logger.info("SSE 客户端已断开")

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.post("/api/hitl")
async def hitl_reply(request: Request):
    """浏览器用户确认/修改小艺回复，并可附加 Claude 指令"""
    body = await request.json()
    reply = body.get("reply", "")
    expert_hint = body.get("expert_hint") or None
    resolved = ev.resolve_hitl(reply, expert_hint)
    return {"ok": resolved}


@app.websocket("/ws/ssh")
async def ssh_log_stream(websocket: WebSocket):
    """
    SSH 到攻击服务器，tail -f attack.log，实时推给 xterm.js。
    只读监控，不需要交互输入。
    """
    await websocket.accept()
    cmd = "tail -n 80 -f /root/shudong/attack.log 2>/dev/null"
    proc = await asyncio.create_subprocess_exec(
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        "root@94.74.110.167",
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        while True:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=60)
            if not line:
                break
            await websocket.send_text(line.decode("utf-8", errors="replace"))
    except (WebSocketDisconnect, asyncio.TimeoutError, ConnectionResetError):
        pass
    finally:
        try:
            proc.terminate()
            await proc.wait()
        except Exception:
            pass


