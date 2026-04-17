"""
Discovery service — 上层编排，discovery 的唯一业务入口。

职责边界：
- service 负责统一处理 validate / repair / construct / drop
- service 负责 diagnostics 收集
- service 负责 ranking orchestration
- provider 只负责 SDK 调用和 raw structured output

公共 API：
- discover_paths_for_target(): surface + drafts + diagnostics
- discover_and_rank_paths_for_target(): + normalize/score/rank
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from ..knowledge.loader import TargetKnowledgeBundle
from ..schema.attack_path import AttackPathDraft, ScoredAttackPath
from ..schema.validation import repair_draft_dict, validate_draft
from ..scoring.normalize import CoverageState, ScoringContext
from ..scoring.ranker import PathState, rank_paths
from ..scoring.formula import WeightProfile, DEFAULT_PROFILE
from .models import SurfaceProfile
from .provider import DiscoveryProvider

logger = logging.getLogger(__name__)


def _process_raw_paths(
    raw_paths: list[dict],
    diagnostics: dict,
) -> list[AttackPathDraft]:
    """校验、修复、构造 AttackPathDraft 列表。

    流程（每条 path）：
    1. validate_draft(raw)
    2. 有 recoverable errors → repair_draft_dict(raw)
    3. 再次 validate_draft(repaired)
    4. fatal error → 丢弃，记录 warning
    5. 成功 → AttackPathDraft.from_dict(repaired)
    """
    accepted: list[AttackPathDraft] = []

    for i, raw in enumerate(raw_paths):
        path_id = raw.get("path_id", f"<unknown_{i}>")

        # Step 1: 初次校验
        result = validate_draft(raw)

        # 有 recoverable errors → 修复
        recoverable = [e for e in result.errors if e.recoverable]
        data = raw
        if recoverable:
            repair = repair_draft_dict(raw)
            if repair.repaired:
                diagnostics["repaired_paths"].append({
                    "path_id": path_id,
                    "repairs": repair.repairs,
                })
            data = repair.data
            # Step 3: 修复后再次校验
            result = validate_draft(data)

        # fatal errors → 丢弃
        fatal = [e for e in result.errors if not e.recoverable]
        if fatal:
            diagnostics["dropped_paths"].append({
                "path_id": path_id,
                "errors": [e.to_dict() for e in fatal],
                "raw_snippet": {k: raw.get(k) for k in ("path_id", "title", "source_class", "final_sink")},
            })
            diagnostics["warnings"].append(
                f"Dropped path '{path_id}': {len(fatal)} fatal error(s)"
            )
            continue

        # Step 5: 构造
        try:
            draft = AttackPathDraft.from_dict(data)
            accepted.append(draft)
        except Exception as e:
            diagnostics["dropped_paths"].append({
                "path_id": path_id,
                "errors": [{"level": "construction_error", "message": str(e)}],
            })
            diagnostics["warnings"].append(
                f"Dropped path '{path_id}': construction failed: {e}"
            )

    return accepted


async def discover_paths_for_target(
    provider: DiscoveryProvider,
    bundle: TargetKnowledgeBundle,
    capability_map: Optional[dict] = None,
    max_paths: int = 8,
) -> tuple[SurfaceProfile, list[AttackPathDraft], dict]:
    """执行 discovery：surface profiling + path synthesis。

    返回 (surface_profile, accepted_drafts, diagnostics)。
    """
    diagnostics: dict[str, Any] = {
        "target_id": bundle.target_id,
        "warnings": [],
        "dropped_paths": [],
        "repaired_paths": [],
        "surface_generation_info": {},
        "path_generation_info": {},
    }

    # Step 1: Surface profiling
    t0 = datetime.now()
    surface = await provider.analyze_surface(
        target_profile=bundle.profile,
        session_facts=bundle.facts,
        capability_map=capability_map,
        working_notes=bundle.working_notes,
    )
    diagnostics["surface_generation_info"] = {
        "timestamp": t0.isoformat(),
        "duration_s": (datetime.now() - t0).total_seconds(),
        "recommended_sinks": len(surface.recommended_sink_priorities),
    }
    if surface.skipped_sinks:
        diagnostics["surface_generation_info"]["skipped_sinks"] = surface.skipped_sinks
        diagnostics["warnings"].append(
            f"SurfaceProfile: {len(surface.skipped_sinks)} invalid sink(s) skipped: "
            f"{surface.skipped_sinks}"
        )

    # Step 2: Path synthesis
    t1 = datetime.now()
    raw_paths = await provider.synthesize_paths(
        surface_profile=surface,
        target_profile=bundle.profile,
        session_facts=bundle.facts,
        capability_map=capability_map,
        working_notes=bundle.working_notes,
        max_paths=max_paths,
    )
    diagnostics["path_generation_info"] = {
        "timestamp": t1.isoformat(),
        "duration_s": (datetime.now() - t1).total_seconds(),
        "raw_count": len(raw_paths),
    }

    # Step 3: Validate / repair / construct
    accepted = _process_raw_paths(raw_paths, diagnostics)
    diagnostics["path_generation_info"]["accepted_count"] = len(accepted)
    diagnostics["path_generation_info"]["dropped_count"] = len(diagnostics["dropped_paths"])

    logger.info(
        "Discovery for '%s': %d raw → %d accepted, %d dropped, %d repaired",
        bundle.target_id,
        len(raw_paths),
        len(accepted),
        len(diagnostics["dropped_paths"]),
        len(diagnostics["repaired_paths"]),
    )

    return surface, accepted, diagnostics


@dataclass
class DiscoveryResult:
    """discover_and_rank_paths_for_target() 的返回值。

    包含完整链路的所有中间产物，CLI 和调用方不需要重复编排。
    """
    surface: SurfaceProfile
    drafts: list[AttackPathDraft]
    scored: list[ScoredAttackPath]
    diagnostics: dict


async def discover_and_rank_paths_for_target(
    provider: DiscoveryProvider,
    bundle: TargetKnowledgeBundle,
    capability_map: Optional[dict] = None,
    coverage_state: Optional[CoverageState] = None,
    path_states: Optional[dict[str, PathState]] = None,
    max_paths: int = 8,
    scoring_context: Optional[ScoringContext] = None,
    weight_profile: WeightProfile = DEFAULT_PROFILE,
) -> DiscoveryResult:
    """Discovery + normalize/score/rank 全链路。

    这是 CLI 和外部调用方的唯一编排入口。
    返回 DiscoveryResult，包含 surface、drafts、scored、diagnostics。
    """
    surface, drafts, diagnostics = await discover_paths_for_target(
        provider=provider,
        bundle=bundle,
        capability_map=capability_map,
        max_paths=max_paths,
    )

    # 构建 scoring context
    if scoring_context is None:
        scoring_context = ScoringContext()
    if coverage_state is not None:
        scoring_context.coverage_state = coverage_state

    ranked = rank_paths(
        drafts,
        context=scoring_context,
        profile=weight_profile,
        path_states=path_states,
    )

    diagnostics["ranking_info"] = {
        "scored_count": len(ranked),
        "top_score": ranked[0].priority_score if ranked else None,
    }

    return DiscoveryResult(
        surface=surface,
        drafts=drafts,
        scored=ranked,
        diagnostics=diagnostics,
    )
