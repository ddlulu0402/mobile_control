"""Discovery 子模块 — 黑盒攻击路径发现。"""

from .models import SurfaceProfile
from .provider import DiscoveryProvider
from .claude_provider import ClaudeDiscoveryProvider
from .service import discover_paths_for_target, discover_and_rank_paths_for_target, DiscoveryResult

__all__ = [
    "SurfaceProfile",
    "DiscoveryProvider",
    "ClaudeDiscoveryProvider",
    "DiscoveryResult",
    "discover_paths_for_target",
    "discover_and_rank_paths_for_target",
]
