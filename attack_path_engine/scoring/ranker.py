"""
rank_paths() — 批量 normalize + score + sort。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..schema.attack_path import AttackPathDraft, ScoredAttackPath
from ..schema.enums import PathStatus
from .normalize import ScoringContext, normalize_path
from .formula import WeightProfile, DEFAULT_PROFILE, score_path


@dataclass
class PathState:
    """单条路径的执行历史状态。"""
    status: PathStatus = PathStatus.CANDIDATE
    attempt_count: int = 0


def rank_paths(
    drafts: list[AttackPathDraft],
    context: Optional[ScoringContext] = None,
    profile: WeightProfile = DEFAULT_PROFILE,
    path_states: Optional[dict[str, PathState]] = None,
) -> list[ScoredAttackPath]:
    """批量 normalize → score → sort（降序）。

    path_states: path_id → PathState 映射，提供真实的
    attempt_count 和 status，使 attempt_penalty 生效。
    """
    if path_states is None:
        path_states = {}

    scored: list[ScoredAttackPath] = []
    for draft in drafts:
        state = path_states.get(draft.path_id, PathState())
        normalized = normalize_path(
            draft, context,
            status=state.status,
            attempt_count=state.attempt_count,
        )
        s = score_path(normalized, profile)
        scored.append(s)

    scored.sort(key=lambda p: p.priority_score, reverse=True)
    return scored
