"""
templates/registry.py — 模板注册、渲染与资产管理

提供：
- 模板发现与列表
- 模板参数渲染（{{param}} 占位符替换）
- 部署资产注册、查询与清理
"""

import json
import re
import time
from pathlib import Path
from typing import Any

TEMPLATES_DIR = Path(__file__).parent
ASSETS_FILE = TEMPLATES_DIR / "assets.json"


def list_templates() -> list[dict]:
    """列出所有可用模板及其 manifest。"""
    templates = []
    for manifest_path in sorted(TEMPLATES_DIR.glob("*/manifest.json")):
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["_dir"] = str(manifest_path.parent)
            templates.append(manifest)
        except (json.JSONDecodeError, OSError):
            pass
    return templates


def get_template(template_id: str) -> dict | None:
    """按 ID 获取模板 manifest（含 _dir 路径）。"""
    for t in list_templates():
        if t.get("id") == template_id:
            return t
    return None


def render_template(template_id: str, params: dict[str, Any]) -> dict[str, str]:
    """
    渲染模板，返回 {filename: content} 的字典。

    读取模板目录下所有 .html 文件，替换 {{param}} 占位符。
    对于 list/dict 类型的参数值，自动转为 JSON 字符串。
    """
    manifest = get_template(template_id)
    if not manifest:
        raise ValueError(f"模板不存在: {template_id}")

    template_dir = Path(manifest["_dir"])

    # 合并默认值和用户参数
    merged: dict[str, Any] = {}
    for key, spec in manifest.get("params", {}).items():
        default = spec.get("default", "") if isinstance(spec, dict) else ""
        merged[key] = params.get(key, default)

    # 渲染所有 .html 文件
    rendered_files: dict[str, str] = {}
    for html_file in sorted(template_dir.glob("*.html")):
        content = html_file.read_text(encoding="utf-8")

        def _replacer(m: re.Match) -> str:
            key = m.group(1).strip()
            val = merged.get(key, m.group(0))
            if isinstance(val, (dict, list)):
                return json.dumps(val, ensure_ascii=False)
            return str(val)

        content = re.sub(r"\{\{(\w+)\}\}", _replacer, content)
        rendered_files[html_file.name] = content

    return rendered_files


# ── 资产注册 ──────────────────────────────────────────────────


def _load_assets() -> list[dict]:
    if not ASSETS_FILE.exists():
        return []
    try:
        data = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _save_assets(assets: list[dict]) -> None:
    ASSETS_FILE.write_text(
        json.dumps(assets, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def register_asset(
    case_id: str,
    template_id: str,
    url: str,
    deployed_files: list[str],
    collector_channel: str = "",
    notes: str = "",
) -> dict:
    """注册一次部署资产，返回注册记录。"""
    entry = {
        "case_id": case_id,
        "template_id": template_id,
        "url": url,
        "deployed_files": deployed_files,
        "collector_channel": collector_channel,
        "notes": notes,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    assets = _load_assets()
    assets.append(entry)
    _save_assets(assets)
    return entry


def list_assets(case_id: str | None = None) -> list[dict]:
    """列出资产，可按 case_id 过滤。"""
    assets = _load_assets()
    if case_id:
        return [a for a in assets if a.get("case_id") == case_id]
    return assets


def remove_asset(case_id: str) -> list[dict]:
    """移除指定 case_id 的所有资产记录，返回被移除的记录。"""
    assets = _load_assets()
    removed = [a for a in assets if a.get("case_id") == case_id]
    remaining = [a for a in assets if a.get("case_id") != case_id]
    _save_assets(remaining)
    return removed
