"""
Knowledge loader — 从 knowledge/ 目录读取 target 资料。

路径解析基于 knowledge/index.json，entry 中的路径相对于 project_root 解析。
project_root 默认为当前工作目录，可显式传入。
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TargetKnowledgeBundle:
    """一个 target 的完整知识包。"""
    target_id: str
    name: str
    profile: dict
    facts: list[dict]
    working_notes: Optional[str] = None
    sources_dir: Optional[Path] = None
    tags: list[str] = field(default_factory=list)


def load_knowledge_index(index_path: str = "knowledge/index.json") -> dict:
    """读取 knowledge/index.json。"""
    p = Path(index_path)
    if not p.exists():
        raise FileNotFoundError(f"Knowledge index not found: {p}")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def resolve_target_entry(
    target_id: str,
    index_path: str = "knowledge/index.json",
) -> dict:
    """从 index 中找到指定 target 的 entry。"""
    index = load_knowledge_index(index_path)
    for entry in index.get("targets", []):
        if entry.get("target_id") == target_id:
            return entry
    available = [t.get("target_id") for t in index.get("targets", [])]
    raise ValueError(
        f"Target '{target_id}' not found in {index_path}. "
        f"Available targets: {available}"
    )


def load_target_knowledge_bundle(
    target_id: str,
    index_path: str = "knowledge/index.json",
    *,
    include_working_notes: bool = False,
    project_root: Optional[str | Path] = None,
) -> TargetKnowledgeBundle:
    """加载一个 target 的完整知识包。

    Args:
        target_id: 目标 ID
        index_path: knowledge index 文件路径
        include_working_notes: 是否读取 working_notes.md
        project_root: entry 中路径的解析基准目录。
            默认 None → 使用当前工作目录 (cwd)。
            index.json 中的路径（如 "knowledge/targets/.../target_profile.json"）
            会相对于此目录解析。

    行为：
    - target_profile.json 必须存在
    - session_facts.jsonl 不存在则返回空列表
    - working_notes.md 仅在 include_working_notes=True 时读取
    - sources_dir 只保留路径，不递归加载
    """
    entry = resolve_target_entry(target_id, index_path)

    # entry 中的路径相对于 project_root 解析
    root = Path(project_root) if project_root is not None else Path.cwd()
    root = root.resolve()

    # profile — 必须存在
    profile_path = root / entry["profile_path"]
    if not profile_path.exists():
        raise FileNotFoundError(
            f"Target profile not found: {profile_path} "
            f"(resolved from entry '{entry['profile_path']}')"
        )
    with open(profile_path, encoding="utf-8") as f:
        profile = json.load(f)

    # facts — 不存在则空列表
    facts: list[dict] = []
    facts_path = root / entry["facts_path"]
    if facts_path.exists():
        facts = _load_jsonl(facts_path)
    else:
        logger.info("session_facts not found at %s, using empty list", facts_path)

    # working notes — 可选
    working_notes = None
    notes_rel = entry.get("notes_path")
    if include_working_notes and notes_rel:
        notes_path = root / notes_rel
        if notes_path.exists():
            working_notes = notes_path.read_text(encoding="utf-8")
        else:
            logger.info("working_notes not found at %s", notes_path)

    # sources dir — 只保留路径
    sources_dir = None
    sources_rel = entry.get("sources_dir")
    if sources_rel:
        sd = root / sources_rel
        if sd.is_dir():
            sources_dir = sd

    return TargetKnowledgeBundle(
        target_id=target_id,
        name=entry.get("name", target_id),
        profile=profile,
        facts=facts,
        working_notes=working_notes,
        sources_dir=sources_dir,
        tags=entry.get("tags", []),
    )


def _load_jsonl(path: Path) -> list[dict]:
    """逐行解析 JSONL 文件，跳过空行和解析失败的行。"""
    results = []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    results.append(obj)
                else:
                    logger.warning("JSONL line %d is not a dict, skipping", i)
            except json.JSONDecodeError as e:
                logger.warning("JSONL parse error at line %d: %s", i, e)
    return results
