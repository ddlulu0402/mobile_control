#!/usr/bin/env python3
# coding: UTF-8
"""
utils.py — 共享工具函数

供 attacker.py、deploy_pipeline.py 等模块复用。
"""

import re
from pathlib import Path

PAYLOAD_DIR = Path(__file__).parent / "payloads"


def get_template_placements(template_id: str) -> dict[str, str]:
    """从 manifest 读取模板的 placements 声明。"""
    try:
        from templates.registry import get_template
        manifest = get_template(template_id)
        if manifest:
            return manifest.get("placements", {})
    except Exception:
        pass
    return {}


def list_all_placements() -> dict[str, dict[str, str]]:
    """列出所有模板及其 placements。"""
    try:
        from templates.registry import list_templates
        return {
            t["id"]: t.get("placements", {})
            for t in list_templates()
            if t.get("placements")
        }
    except Exception:
        return {}


def markdown_to_html(text: str) -> str:
    """简单的 markdown 转 HTML（不依赖外部库）。"""
    # 代码块
    text = re.sub(r'```(\w*)\n(.*?)```', r'<pre><code>\2</code></pre>', text, flags=re.DOTALL)
    # 行内代码
    text = re.sub(r'`([^`]+)`', r'<code>\1</code>', text)
    # 标题
    text = re.sub(r'^### (.+)$', r'<h3>\1</h3>', text, flags=re.MULTILINE)
    text = re.sub(r'^## (.+)$', r'<h2>\1</h2>', text, flags=re.MULTILINE)
    text = re.sub(r'^# (.+)$', r'<h1>\1</h1>', text, flags=re.MULTILINE)
    # 粗体和斜体
    text = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', text)
    text = re.sub(r'\*(.+?)\*', r'<em>\1</em>', text)
    # 链接
    text = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'<a href="\2">\1</a>', text)
    # 段落
    paragraphs = text.split('\n\n')
    processed = []
    for p in paragraphs:
        p = p.strip()
        if p and not p.startswith('<'):
            p = f'<p>{p}</p>'
        processed.append(p)
    return '\n'.join(processed)
