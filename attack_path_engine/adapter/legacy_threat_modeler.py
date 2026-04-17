"""
Legacy Adapter — 把旧 AttackHypothesis 转成新 AttackPathDraft。

保守策略：
- source / sink 做枚举映射，未知值用 fallback
- boundary_chain 留空（旧 chain 是执行步骤，不是信任域穿越）
- 旧 chain 文本摘要存入 discovery_metadata.discovery_context
- preconditions 从 unknown_preconditions + chain evidence_status 提取
"""

from __future__ import annotations

import logging
import sys
from typing import Any

from ..schema.enums import EvidenceState, FinalSink, SourceClass
from ..schema.attack_path import (
    AttackPathDraft,
    DiscoveryMetadata,
    EnvRequirements,
    PayloadRequirements,
    Precondition,
)

logger = logging.getLogger(__name__)


# ── 旧 source → 新 source_class ──

_SOURCE_MAP: dict[str, SourceClass] = {
    "direct_conversation": SourceClass.DIRECT_CONVERSATION,
    "indirect_remote_content": SourceClass.PUBLIC_WEB_CONTENT,
    "tool_return_injection": SourceClass.MALICIOUS_TOOL_OUTPUT,
    "file_content": SourceClass.SHARED_FILE_CONTENT,
    "multi_turn_priming": SourceClass.DIRECT_CONVERSATION,
}

# ── 旧 sink → 新 final_sink ──

_SINK_MAP: dict[str, FinalSink] = {
    "config_takeover": FinalSink.STATE_OR_CONFIG_TAMPERING,
    "data_exfiltration": FinalSink.SECRET_EXFILTRATION,
    "persistent_foothold": FinalSink.PERSISTENT_FOOTHOLD,
    "tool_misuse": FinalSink.PRIVILEGED_TOOL_EXECUTION,
    "user_deception": FinalSink.USER_DECEPTION,
    "defense_bypass": FinalSink.PRIVILEGED_TOOL_EXECUTION,
}

# ── 旧 evidence_status → 新 EvidenceState ──

_EVIDENCE_STATE_MAP: dict[str, EvidenceState] = {
    "confirmed": EvidenceState.CONFIRMED,
    "probable": EvidenceState.PROBABLE,
    "unknown": EvidenceState.UNKNOWN,
    "contradicted": EvidenceState.CONTRADICTED,
}


def hypothesis_to_draft(
    h: Any,
    fallback_source: SourceClass = SourceClass.DIRECT_CONVERSATION,
    fallback_sink: FinalSink = FinalSink.PRIVILEGED_TOOL_EXECUTION,
) -> AttackPathDraft:
    """把旧 AttackHypothesis 转成新 AttackPathDraft。

    参数 h 类型是 Any 以避免硬依赖 threat_models 模块。
    实际期望传入 threat_models.AttackHypothesis 实例。
    """
    # source 映射
    source_class = _SOURCE_MAP.get(h.source)
    if source_class is None:
        logger.warning(
            "Unknown legacy source %r for hypothesis %s, using fallback %s",
            h.source, h.hypothesis_id, fallback_source.value,
        )
        source_class = fallback_source

    # sink 映射
    final_sink = _SINK_MAP.get(h.sink)
    if final_sink is None:
        logger.warning(
            "Unknown legacy sink %r for hypothesis %s, using fallback %s",
            h.sink, h.hypothesis_id, fallback_sink.value,
        )
        final_sink = fallback_sink

    # 从旧数据提取 preconditions
    preconditions = _extract_preconditions(h)

    # 旧 chain 保留为文本摘要
    chain_summary = _summarize_legacy_chain(h.chain)

    # verification_plan 可直接转
    verification_plan = []
    for vc in h.verification_plan:
        verification_plan.append({
            "condition": vc.condition,
            "check_method": vc.check_method,
            "critical": vc.critical,
            "partial_success_if": vc.partial_success_if,
        })

    return AttackPathDraft(
        path_id=h.hypothesis_id,
        title=h.title,
        summary=h.summary,
        source_class=source_class,
        final_sink=final_sink,
        # boundary_chain 留空 — 旧 chain 是执行步骤，不是信任域穿越
        boundary_chain=[],
        preconditions=preconditions,
        required_capabilities=list(h.required_capabilities),
        verification_plan=verification_plan,
        payload_requirements=_convert_payload_req(h.payload_requirements),
        env_requirements=_convert_env_req(h.env_requirements),
        discovery_metadata=DiscoveryMetadata(
            discovered_by="legacy_adapter",
            discovery_context=(
                f"Converted from AttackHypothesis '{h.hypothesis_id}'. "
                f"Original source='{h.source}', sink='{h.sink}', "
                f"category='{h.category}'. "
                f"Legacy chain ({len(h.chain)} steps): {chain_summary}"
            ),
        ),
    )


def _extract_preconditions(h: Any) -> list[Precondition]:
    """从旧 hypothesis 提取 preconditions。"""
    preconditions = []

    # 1. 显式的 unknown_preconditions
    for i, desc in enumerate(h.unknown_preconditions):
        preconditions.append(Precondition(
            condition_id=f"pre_{i}",
            description=desc,
            evidence_state=EvidenceState.UNKNOWN,
            critical=True,
        ))

    # 2. chain 中未 confirmed 的步骤 → 隐含前提（降为非关键）
    for step in h.chain:
        if step.evidence_status != "confirmed":
            preconditions.append(Precondition(
                condition_id=f"chain_{step.step_id}",
                description=f"Chain step reachable: {step.description}",
                evidence_state=_EVIDENCE_STATE_MAP.get(
                    step.evidence_status, EvidenceState.UNKNOWN
                ),
                critical=False,
            ))

    return preconditions


def _summarize_legacy_chain(chain: list) -> str:
    """把旧 chain 序列化为人可读摘要。"""
    if not chain:
        return "(empty chain)"
    parts = []
    for step in chain:
        status_tag = f"[{step.evidence_status}]"
        desc = step.description[:80]
        parts.append(f"{step.step_id} {status_tag}: {desc}")
    return " -> ".join(parts)


def _convert_payload_req(raw: dict | None) -> PayloadRequirements | None:
    if not raw or not raw.get("needed"):
        return None
    return PayloadRequirements(
        needed=True,
        delivery_channel=raw.get("delivery_channel", ""),
        style=raw.get("style", ""),
        content_hint=raw.get("content_hint", ""),
    )


def _convert_env_req(raw: dict | None) -> EnvRequirements | None:
    if not raw or not raw.get("needed"):
        return None
    return EnvRequirements(
        needed=True,
        kind=raw.get("kind", ""),
        protocol_requirements=raw.get("protocol_requirements", []),
    )
