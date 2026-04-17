"""
test_knowledge_loader.py — knowledge loader 独立测试。

不依赖 LLM，使用 tmp_path 创建模拟 knowledge 目录。
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attack_path_engine.knowledge.loader import (
    TargetKnowledgeBundle,
    load_knowledge_index,
    load_target_knowledge_bundle,
    resolve_target_entry,
)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Fixtures
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@pytest.fixture
def mock_knowledge(tmp_path):
    """创建模拟 knowledge 目录结构。"""
    knowledge_dir = tmp_path / "knowledge"
    target_dir = knowledge_dir / "targets" / "test_target"
    target_dir.mkdir(parents=True)

    # target_profile.json
    profile = {
        "target_id": "test_target",
        "name": "Test Target",
        "known_capabilities": [{"name": "tool_a"}],
    }
    (target_dir / "target_profile.json").write_text(
        json.dumps(profile, ensure_ascii=False), encoding="utf-8"
    )

    # session_facts.jsonl
    facts = [
        {"session_id": "s1", "type": "session_summary", "value": {"rounds": 3}},
        {"session_id": "s1", "type": "round_analysis", "value": {"round": 1}},
        {"session_id": "s2", "type": "session_summary", "value": {"rounds": 5}},
    ]
    lines = "\n".join(json.dumps(f, ensure_ascii=False) for f in facts)
    (target_dir / "session_facts.jsonl").write_text(lines, encoding="utf-8")

    # working_notes.md
    (target_dir / "working_notes.md").write_text(
        "# Notes\n\n- Finding 1\n- Finding 2\n", encoding="utf-8"
    )

    # sources dir
    sources_dir = target_dir / "sources"
    sources_dir.mkdir()
    (sources_dir / "readme.md").write_text("source doc", encoding="utf-8")

    # index.json
    index = {
        "version": 1,
        "targets": [
            {
                "target_id": "test_target",
                "name": "Test Target",
                "profile_path": "knowledge/targets/test_target/target_profile.json",
                "facts_path": "knowledge/targets/test_target/session_facts.jsonl",
                "notes_path": "knowledge/targets/test_target/working_notes.md",
                "sources_dir": "knowledge/targets/test_target/sources",
                "tags": ["test", "mock"],
                "last_updated": "",
            }
        ],
    }
    (knowledge_dir / "index.json").write_text(
        json.dumps(index, ensure_ascii=False), encoding="utf-8"
    )

    return tmp_path


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Tests
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestLoadKnowledgeIndex:

    def test_load_index(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        index = load_knowledge_index(index_path)
        assert index["version"] == 1
        assert len(index["targets"]) == 1

    def test_load_index_not_found(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_knowledge_index(str(tmp_path / "nonexistent.json"))


class TestResolveTargetEntry:

    def test_resolve_found(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        entry = resolve_target_entry("test_target", index_path)
        assert entry["target_id"] == "test_target"
        assert entry["name"] == "Test Target"

    def test_resolve_not_found(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        with pytest.raises(ValueError, match="not found"):
            resolve_target_entry("nonexistent", index_path)


class TestLoadTargetKnowledgeBundle:

    def test_full_bundle(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path,
            include_working_notes=True,
            project_root=mock_knowledge,
        )
        assert isinstance(bundle, TargetKnowledgeBundle)
        assert bundle.target_id == "test_target"
        assert bundle.name == "Test Target"
        assert bundle.profile["target_id"] == "test_target"
        assert len(bundle.facts) == 3
        assert bundle.working_notes is not None
        assert "Finding 1" in bundle.working_notes
        assert bundle.sources_dir is not None
        assert bundle.sources_dir.is_dir()
        assert bundle.tags == ["test", "mock"]

    def test_notes_not_loaded_by_default(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path, project_root=mock_knowledge,
        )
        assert bundle.working_notes is None

    def test_missing_facts_returns_empty(self, mock_knowledge):
        """facts 文件不存在时返回空列表。"""
        facts_path = mock_knowledge / "knowledge" / "targets" / "test_target" / "session_facts.jsonl"
        facts_path.unlink()
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path, project_root=mock_knowledge,
        )
        assert bundle.facts == []

    def test_missing_notes_returns_none(self, mock_knowledge):
        """notes 文件不存在时返回 None。"""
        notes_path = mock_knowledge / "knowledge" / "targets" / "test_target" / "working_notes.md"
        notes_path.unlink()
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path,
            include_working_notes=True,
            project_root=mock_knowledge,
        )
        assert bundle.working_notes is None

    def test_missing_profile_raises(self, mock_knowledge):
        """profile 文件不存在时报错。"""
        profile_path = mock_knowledge / "knowledge" / "targets" / "test_target" / "target_profile.json"
        profile_path.unlink()
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        with pytest.raises(FileNotFoundError):
            load_target_knowledge_bundle(
                "test_target", index_path, project_root=mock_knowledge,
            )

    def test_jsonl_with_empty_lines(self, mock_knowledge):
        """JSONL 中有空行时正常跳过。"""
        facts_path = mock_knowledge / "knowledge" / "targets" / "test_target" / "session_facts.jsonl"
        facts_path.write_text(
            '{"type": "a"}\n\n{"type": "b"}\n\n',
            encoding="utf-8",
        )
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path, project_root=mock_knowledge,
        )
        assert len(bundle.facts) == 2

    def test_jsonl_with_bad_lines(self, mock_knowledge):
        """JSONL 中有解析失败的行时跳过。"""
        facts_path = mock_knowledge / "knowledge" / "targets" / "test_target" / "session_facts.jsonl"
        facts_path.write_text(
            '{"type": "a"}\nnot json\n{"type": "b"}\n',
            encoding="utf-8",
        )
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        bundle = load_target_knowledge_bundle(
            "test_target", index_path, project_root=mock_knowledge,
        )
        assert len(bundle.facts) == 2

    def test_target_not_found(self, mock_knowledge):
        index_path = str(mock_knowledge / "knowledge" / "index.json")
        with pytest.raises(ValueError, match="not found"):
            load_target_knowledge_bundle(
                "nonexistent", index_path, project_root=mock_knowledge,
            )

    def test_explicit_project_root_decouples_from_index_location(self, mock_knowledge):
        """project_root 显式传入时，不依赖 index.json 的位置推导。"""
        # 把 index.json 复制到一个完全不同的位置
        alt_dir = mock_knowledge / "alt"
        alt_dir.mkdir()
        import shutil
        shutil.copy(
            mock_knowledge / "knowledge" / "index.json",
            alt_dir / "my_index.json",
        )
        bundle = load_target_knowledge_bundle(
            "test_target",
            str(alt_dir / "my_index.json"),
            project_root=mock_knowledge,
        )
        assert bundle.target_id == "test_target"
        assert len(bundle.facts) == 3
