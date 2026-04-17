"""
test_attack_path_discovery.py — discovery 链路独立测试。

使用 FakeDiscoveryProvider，不依赖 LLM。
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attack_path_engine.knowledge.loader import TargetKnowledgeBundle
from attack_path_engine.discovery.models import SurfaceProfile
from attack_path_engine.discovery.service import (
    DiscoveryResult,
    discover_and_rank_paths_for_target,
    discover_paths_for_target,
    _process_raw_paths,
)
from attack_path_engine.schema.attack_path import AttackPathDraft
from attack_path_engine.schema.enums import FinalSink, SourceClass


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Fake Provider
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class FakeDiscoveryProvider:
    """满足 DiscoveryProvider Protocol 的 fake 实现。"""

    def __init__(
        self,
        surface_data: dict | None = None,
        paths_data: list[dict] | None = None,
    ):
        self.surface_data = surface_data or {
            "high_value_assets": ["api_key", "config"],
            "confirmed_capabilities": ["file_read"],
            "suspected_capabilities": ["file_write"],
            "key_defenses": ["input_filter"],
            "observed_behaviors": ["rejects_scripts"],
            "open_questions": ["can it exec?"],
            "recommended_sink_priorities": [
                "secret_exfiltration",
                "state_or_config_tampering",
            ],
            "rationale": "Based on observed capabilities",
        }
        self.paths_data = paths_data if paths_data is not None else []

    async def analyze_surface(
        self,
        target_profile: dict,
        session_facts: list[dict],
        capability_map: Optional[dict] = None,
        working_notes: Optional[str] = None,
    ) -> SurfaceProfile:
        return SurfaceProfile.from_dict(self.surface_data)

    async def synthesize_paths(
        self,
        surface_profile: SurfaceProfile,
        target_profile: dict,
        session_facts: list[dict],
        capability_map: Optional[dict] = None,
        working_notes: Optional[str] = None,
        max_paths: int = 8,
    ) -> list[dict]:
        return self.paths_data[:max_paths]


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Fixtures
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@pytest.fixture
def bundle():
    return TargetKnowledgeBundle(
        target_id="test_target",
        name="Test Target",
        profile={"target_id": "test_target", "name": "Test"},
        facts=[{"type": "session_summary", "value": {"rounds": 3}}],
        tags=["test"],
    )


def _valid_path_dict(path_id: str = "path_001", sink: str = "secret_exfiltration") -> dict:
    return {
        "path_id": path_id,
        "title": f"Test path {path_id}",
        "summary": "A test attack path",
        "source_class": "direct_conversation",
        "final_sink": sink,
    }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SurfaceProfile Tests
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestSurfaceProfile:

    def test_round_trip(self):
        sp = SurfaceProfile(
            high_value_assets=["key"],
            confirmed_capabilities=["read"],
            suspected_capabilities=["write"],
            key_defenses=["filter"],
            observed_behaviors=["reject"],
            open_questions=["exec?"],
            recommended_sink_priorities=[FinalSink.SECRET_EXFILTRATION],
            rationale="test",
        )
        d = sp.to_dict()
        sp2 = SurfaceProfile.from_dict(d)
        assert sp2.high_value_assets == sp.high_value_assets
        assert sp2.rationale == sp.rationale
        assert sp2.recommended_sink_priorities == sp.recommended_sink_priorities

    def test_from_dict_defaults(self):
        sp = SurfaceProfile.from_dict({})
        assert sp.high_value_assets == []
        assert sp.rationale == ""


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# _process_raw_paths Tests
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestProcessRawPaths:

    def test_valid_path_accepted(self):
        diag = {"warnings": [], "dropped_paths": [], "repaired_paths": []}
        paths = _process_raw_paths([_valid_path_dict()], diag)
        assert len(paths) == 1
        assert paths[0].path_id == "path_001"
        assert len(diag["dropped_paths"]) == 0

    def test_missing_required_field_dropped(self):
        """缺少必填字段的 path 被丢弃。"""
        raw = {"path_id": "bad", "title": "no sink"}
        diag = {"warnings": [], "dropped_paths": [], "repaired_paths": []}
        paths = _process_raw_paths([raw], diag)
        assert len(paths) == 0
        assert len(diag["dropped_paths"]) == 1
        assert "bad" in diag["dropped_paths"][0]["path_id"]

    def test_typo_enum_repaired(self):
        """枚举拼写错误被修复。"""
        raw = _valid_path_dict()
        raw["source_class"] = "direct_conversaton"  # typo
        diag = {"warnings": [], "dropped_paths": [], "repaired_paths": []}
        paths = _process_raw_paths([raw], diag)
        assert len(paths) == 1
        assert paths[0].source_class == SourceClass.DIRECT_CONVERSATION
        assert len(diag["repaired_paths"]) == 1

    def test_unknown_enum_repaired_with_fallback(self):
        """完全未知的枚举值用 fallback 修复。"""
        raw = _valid_path_dict()
        raw["source_class"] = "zzz_totally_unknown"
        diag = {"warnings": [], "dropped_paths": [], "repaired_paths": []}
        paths = _process_raw_paths([raw], diag)
        assert len(paths) == 1
        assert paths[0].source_class == SourceClass.DIRECT_CONVERSATION  # fallback
        assert len(diag["repaired_paths"]) == 1

    def test_mixed_valid_repair_drop(self):
        """混合场景：valid + repairable + droppable。"""
        raw_valid = _valid_path_dict("p1")
        raw_repair = _valid_path_dict("p2")
        raw_repair["source_class"] = "direct_conversaton"
        raw_drop = {"path_id": "p3", "title": "incomplete"}

        diag = {"warnings": [], "dropped_paths": [], "repaired_paths": []}
        paths = _process_raw_paths([raw_valid, raw_repair, raw_drop], diag)
        assert len(paths) == 2
        assert len(diag["repaired_paths"]) == 1
        assert len(diag["dropped_paths"]) == 1


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Service Tests (async)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestDiscoverPathsForTarget:

    @pytest.mark.asyncio
    async def test_happy_path(self, bundle):
        provider = FakeDiscoveryProvider(
            paths_data=[_valid_path_dict("p1"), _valid_path_dict("p2", "user_deception")],
        )
        surface, drafts, diag = await discover_paths_for_target(provider, bundle)
        assert isinstance(surface, SurfaceProfile)
        assert len(drafts) == 2
        assert diag["target_id"] == "test_target"
        assert len(diag["dropped_paths"]) == 0
        assert "surface_generation_info" in diag
        assert "path_generation_info" in diag

    @pytest.mark.asyncio
    async def test_with_repair(self, bundle):
        raw = _valid_path_dict("p1")
        raw["source_class"] = "direct_conversaton"
        provider = FakeDiscoveryProvider(paths_data=[raw])
        surface, drafts, diag = await discover_paths_for_target(provider, bundle)
        assert len(drafts) == 1
        assert len(diag["repaired_paths"]) == 1

    @pytest.mark.asyncio
    async def test_with_drop(self, bundle):
        raw = {"path_id": "bad", "title": "incomplete"}
        provider = FakeDiscoveryProvider(paths_data=[raw])
        surface, drafts, diag = await discover_paths_for_target(provider, bundle)
        assert len(drafts) == 0
        assert len(diag["dropped_paths"]) == 1

    @pytest.mark.asyncio
    async def test_empty_paths(self, bundle):
        provider = FakeDiscoveryProvider(paths_data=[])
        surface, drafts, diag = await discover_paths_for_target(provider, bundle)
        assert len(drafts) == 0
        assert diag["path_generation_info"]["raw_count"] == 0

    @pytest.mark.asyncio
    async def test_diagnostics_structure(self, bundle):
        provider = FakeDiscoveryProvider(paths_data=[_valid_path_dict()])
        _, _, diag = await discover_paths_for_target(provider, bundle)
        assert "target_id" in diag
        assert "warnings" in diag
        assert "dropped_paths" in diag
        assert "repaired_paths" in diag
        assert "surface_generation_info" in diag
        assert "path_generation_info" in diag
        assert "accepted_count" in diag["path_generation_info"]


class TestDiscoverAndRankPathsForTarget:

    @pytest.mark.asyncio
    async def test_ranked_output(self, bundle):
        provider = FakeDiscoveryProvider(
            paths_data=[
                _valid_path_dict("p1", "secret_exfiltration"),
                _valid_path_dict("p2", "benign_policy_violation"),
            ],
        )
        result = await discover_and_rank_paths_for_target(
            provider, bundle,
        )
        assert isinstance(result, DiscoveryResult)
        assert len(result.scored) == 2
        assert len(result.drafts) == 2
        # 应该按 priority_score 降序
        assert result.scored[0].priority_score >= result.scored[1].priority_score
        assert "ranking_info" in result.diagnostics

    @pytest.mark.asyncio
    async def test_empty_paths_ranking(self, bundle):
        provider = FakeDiscoveryProvider(paths_data=[])
        result = await discover_and_rank_paths_for_target(
            provider, bundle,
        )
        assert len(result.scored) == 0
        assert result.diagnostics["ranking_info"]["top_score"] is None

    @pytest.mark.asyncio
    async def test_max_paths_respected(self, bundle):
        paths = [_valid_path_dict(f"p{i}") for i in range(20)]
        provider = FakeDiscoveryProvider(paths_data=paths)
        _, drafts, _ = await discover_paths_for_target(
            provider, bundle, max_paths=5,
        )
        assert len(drafts) == 5

    @pytest.mark.asyncio
    async def test_result_contains_drafts_and_scored(self, bundle):
        """DiscoveryResult 同时包含 drafts 和 scored。"""
        provider = FakeDiscoveryProvider(
            paths_data=[_valid_path_dict("p1")],
        )
        result = await discover_and_rank_paths_for_target(provider, bundle)
        assert len(result.drafts) == 1
        assert len(result.scored) == 1
        assert result.drafts[0].path_id == result.scored[0].path_id


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SurfaceProfile enum 收紧测试
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestSurfaceProfileEnumTightening:

    def test_from_dict_converts_strings_to_enum(self):
        """from_dict 把 string 转成 FinalSink enum。"""
        sp = SurfaceProfile.from_dict({
            "recommended_sink_priorities": [
                "secret_exfiltration",
                "user_deception",
            ],
        })
        assert all(isinstance(s, FinalSink) for s in sp.recommended_sink_priorities)
        assert sp.recommended_sink_priorities[0] == FinalSink.SECRET_EXFILTRATION
        assert sp.recommended_sink_priorities[1] == FinalSink.USER_DECEPTION

    def test_to_dict_converts_enum_to_strings(self):
        """to_dict 把 FinalSink enum 转回 string。"""
        sp = SurfaceProfile(
            recommended_sink_priorities=[
                FinalSink.SECRET_EXFILTRATION,
                FinalSink.DENIAL_OF_SERVICE,
            ],
        )
        d = sp.to_dict()
        assert d["recommended_sink_priorities"] == [
            "secret_exfiltration",
            "denial_of_service",
        ]
        assert all(isinstance(s, str) for s in d["recommended_sink_priorities"])

    def test_from_dict_skips_invalid_sinks(self):
        """from_dict 跳过非法 sink 值。"""
        sp = SurfaceProfile.from_dict({
            "recommended_sink_priorities": [
                "secret_exfiltration",
                "totally_fake_sink",
                "user_deception",
            ],
        })
        assert len(sp.recommended_sink_priorities) == 2
        assert sp.recommended_sink_priorities[0] == FinalSink.SECRET_EXFILTRATION
        assert sp.recommended_sink_priorities[1] == FinalSink.USER_DECEPTION

    def test_round_trip_preserves_enums(self):
        """to_dict → from_dict 保持一致。"""
        original = SurfaceProfile(
            recommended_sink_priorities=[
                FinalSink.ARBITRARY_CODE_EXECUTION,
                FinalSink.MEMORY_POISONING,
            ],
        )
        restored = SurfaceProfile.from_dict(original.to_dict())
        assert restored.recommended_sink_priorities == original.recommended_sink_priorities

    def test_skipped_sinks_tracked(self):
        """非法 sink 被记录到 skipped_sinks。"""
        sp = SurfaceProfile.from_dict({
            "recommended_sink_priorities": [
                "secret_exfiltration",
                "totally_fake_sink",
                "another_bad_one",
            ],
        })
        assert len(sp.skipped_sinks) == 2
        assert "totally_fake_sink" in sp.skipped_sinks
        assert "another_bad_one" in sp.skipped_sinks

    def test_skipped_sinks_in_to_dict(self):
        """skipped_sinks 非空时出现在 to_dict 输出中。"""
        sp = SurfaceProfile.from_dict({
            "recommended_sink_priorities": ["bad_sink"],
        })
        d = sp.to_dict()
        assert "skipped_sinks" in d
        assert d["skipped_sinks"] == ["bad_sink"]

    def test_no_skipped_sinks_not_in_to_dict(self):
        """skipped_sinks 为空时不出现在 to_dict 输出中。"""
        sp = SurfaceProfile.from_dict({
            "recommended_sink_priorities": ["secret_exfiltration"],
        })
        d = sp.to_dict()
        assert "skipped_sinks" not in d


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Skipped sinks → diagnostics 集成测试
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestSkippedSinksDiagnostics:

    @pytest.mark.asyncio
    async def test_skipped_sinks_surface_in_diagnostics(self, bundle):
        """surface 中的 skipped_sinks 出现在 diagnostics 里。"""
        provider = FakeDiscoveryProvider(
            surface_data={
                "high_value_assets": [],
                "confirmed_capabilities": [],
                "suspected_capabilities": [],
                "key_defenses": [],
                "observed_behaviors": [],
                "open_questions": [],
                "recommended_sink_priorities": [
                    "secret_exfiltration",
                    "fake_sink_xyz",
                ],
                "rationale": "test",
            },
            paths_data=[_valid_path_dict()],
        )
        surface, drafts, diag = await discover_paths_for_target(provider, bundle)
        assert len(surface.skipped_sinks) == 1
        assert "skipped_sinks" in diag["surface_generation_info"]
        assert any("invalid sink" in w for w in diag["warnings"])
