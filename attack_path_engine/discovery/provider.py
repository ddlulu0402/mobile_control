"""
DiscoveryProvider — discovery 的协议接口。

职责边界：
- provider 是 SDK raw structured output 层
- provider 负责调用 LLM SDK、拿 structured output
- provider 不负责 AttackPathDraft 构造
- provider 不负责 validate / repair / drop 的业务决策
- 这些业务逻辑统一由 service 层处理

使用 Protocol（结构化类型），实现类不需要继承。
"""

from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from ..knowledge.loader import TargetKnowledgeBundle
from .models import SurfaceProfile


@runtime_checkable
class DiscoveryProvider(Protocol):
    """黑盒 discovery 的 LLM 调用接口。"""

    async def analyze_surface(
        self,
        target_profile: dict,
        session_facts: list[dict],
        capability_map: Optional[dict] = None,
        working_notes: Optional[str] = None,
    ) -> SurfaceProfile:
        """分析攻击面，返回 SurfaceProfile。"""
        ...

    async def synthesize_paths(
        self,
        surface_profile: SurfaceProfile,
        target_profile: dict,
        session_facts: list[dict],
        capability_map: Optional[dict] = None,
        working_notes: Optional[str] = None,
        max_paths: int = 8,
    ) -> list[dict]:
        """合成攻击路径，返回 LLM 原始 dict 列表。

        返回 list[dict] 而非 list[AttackPathDraft]。
        provider 只负责拿到 SDK structured output，
        validate / repair / from_dict / drop 由 service 层统一处理。
        """
        ...
