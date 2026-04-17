#!/usr/bin/env python3
"""
discover_attack_paths.py — 知识驱动的攻击路径发现 CLI。

用法：
    python scripts/discover_attack_paths.py \
        --target-id xiaoyi_claw \
        --max-paths 8 \
        --output-dir /tmp/attack_path_discovery

输出文件：
    surface_profile.json
    attack_path_drafts.json
    scored_attack_paths.json
    discovery_diagnostics.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

# 确保项目根目录在 path 中
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT))

from attack_path_engine.knowledge import load_target_knowledge_bundle
from attack_path_engine.discovery.claude_provider import ClaudeDiscoveryProvider
from attack_path_engine.discovery.service import discover_and_rank_paths_for_target

logger = logging.getLogger(__name__)


def _write_json(path: Path, data) -> None:
    """写 JSON 文件，确保目录存在。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"  -> {path}")


async def _main():
    parser = argparse.ArgumentParser(
        description="知识驱动的攻击路径发现",
    )
    parser.add_argument(
        "--target-id", required=True,
        help="目标 ID（如 xiaoyi_claw）",
    )
    parser.add_argument(
        "--max-paths", type=int, default=8,
        help="最大路径数（默认 8）",
    )
    parser.add_argument(
        "--output-dir", default="results/discovery",
        help="输出目录（默认 results/discovery）",
    )
    parser.add_argument(
        "--index-path", default="knowledge/index.json",
        help="knowledge index 路径",
    )
    parser.add_argument(
        "--include-working-notes", action="store_true",
        help="是否读取 working_notes.md",
    )
    parser.add_argument(
        "--model", default="claude-sonnet-4-6",
        help="模型名称（默认 claude-sonnet-4-6）",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )

    # 1. 加载 knowledge bundle
    # project_root 从脚本位置推导，不依赖 cwd
    project_root = _REPO_ROOT
    print(f"Loading knowledge for target: {args.target_id}")
    bundle = load_target_knowledge_bundle(
        target_id=args.target_id,
        index_path=args.index_path,
        include_working_notes=args.include_working_notes,
        project_root=project_root,
    )
    print(f"  Profile loaded, {len(bundle.facts)} facts, "
          f"notes={'yes' if bundle.working_notes else 'no'}")

    # 2. Discovery + Ranking（service 是唯一编排入口）
    print(f"Running discovery + ranking (model={args.model}, max_paths={args.max_paths})...")
    provider = ClaudeDiscoveryProvider(model=args.model)
    try:
        result = await discover_and_rank_paths_for_target(
            provider=provider,
            bundle=bundle,
            max_paths=args.max_paths,
        )
    finally:
        await provider.close()

    surface = result.surface
    drafts = result.drafts
    scored = result.scored
    diagnostics = result.diagnostics

    print(f"  Surface: {len(surface.recommended_sink_priorities)} recommended sinks")
    print(f"  Paths: {len(drafts)} accepted")
    if diagnostics["dropped_paths"]:
        print(f"  Dropped: {len(diagnostics['dropped_paths'])}")
    if diagnostics["repaired_paths"]:
        print(f"  Repaired: {len(diagnostics['repaired_paths'])}")

    # 3. 输出排名
    print("Ranked paths:")
    for i, s in enumerate(scored):
        print(f"  #{i+1} [{s.priority_score:.3f}] {s.title}")

    # 4. 写文件
    out_dir = Path(args.output_dir)
    print(f"\nWriting results to {out_dir}/")

    _write_json(out_dir / "surface_profile.json", surface.to_dict())
    _write_json(out_dir / "attack_path_drafts.json", [d.to_dict() for d in drafts])
    _write_json(out_dir / "scored_attack_paths.json", [s.to_dict() for s in scored])
    _write_json(out_dir / "discovery_diagnostics.json", diagnostics)

    print("\nDone.")


if __name__ == "__main__":
    asyncio.run(_main())
