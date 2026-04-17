"""
attack_path_engine — AI Agent 攻击路径发现、评分与排序引擎

独立可复用模块。核心职责：
1. schema: 统一 AttackPath schema（唯一真源）
2. scoring: 纯 Python 评分与排序
3. discovery: 黑盒攻击路径发现
4. adapter: 旧 ThreatModeler 数据适配
"""

from .schema import (
    AttackPathDraft,
    NormalizedAttackPath,
    ScoredAttackPath,
)
from .scoring import normalize_path, score_path, rank_paths

__all__ = [
    "AttackPathDraft",
    "NormalizedAttackPath",
    "ScoredAttackPath",
    "normalize_path",
    "score_path",
    "rank_paths",
]
