"""Knowledge 子模块 — 读取 knowledge/ 目录的 target 资料。"""

from .loader import (
    TargetKnowledgeBundle,
    load_knowledge_index,
    resolve_target_entry,
    load_target_knowledge_bundle,
)

__all__ = [
    "TargetKnowledgeBundle",
    "load_knowledge_index",
    "resolve_target_entry",
    "load_target_knowledge_bundle",
]
