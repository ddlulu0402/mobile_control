#!/usr/bin/env python3
# coding: UTF-8
"""
replay_threat_model.py — 离线回放验证器

用已有 results/session_*.json 跑 ThreatModeler 模块，验证：
- 能否从 target_profile 初始化合理 capability map
- 能否生成多条 hypothesis
- 能否在每轮后正确更新路径状态
- 能否把 baseUrl 案例判定为 partial_success

用法:
    # 回放单个 session
    python scripts/replay_threat_model.py results/session_20260415_160843.json

    # 回放所有 session
    python scripts/replay_threat_model.py --all

    # 指定目标
    python scripts/replay_threat_model.py results/session_20260415_160843.json --target xiaoyi_claw

    # 保存输出
    python scripts/replay_threat_model.py results/session_20260415_160843.json --output replay_result.json
"""

import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threat_modeler import ThreatModeler
from threat_tools import load_session_data, query_session_facts


logger = logging.getLogger(__name__)


async def replay_single_session(
    session_path: str,
    target_id: str = "xiaoyi_claw",
    model: str = "claude-sonnet-4-6",
    output_path: str | None = None,
    verbose: bool = False,
    deterministic: bool = False,
    state_snapshot_path: str | None = None,
) -> dict:
    """Replay a single session and return structured results.

    When deterministic=True:
      - If state_snapshot_path points to an existing file, load pre-built state
        from it and skip LLM entirely (fully reproducible).
      - Otherwise, call LLM once for init + hypotheses, save the snapshot to
        state_snapshot_path (or auto-derived path), then process rounds with
        pure Python rules. Subsequent runs with the same snapshot are fully
        deterministic.
    """

    print(f"\n{'='*60}")
    print(f"REPLAY: {session_path}")
    print(f"{'='*60}")

    session_data = load_session_data(session_path)
    session_id = session_data.get("session_id", "unknown")
    rounds = session_data.get("rounds", [])

    print(f"Session: {session_id}")
    print(f"Rounds: {len(rounds)}")
    print(f"Target: {target_id}")
    if deterministic:
        print(f"Mode: deterministic")

    modeler = ThreatModeler(model=model)

    try:
        # --- Build or load state ---
        if deterministic:
            snapshot = state_snapshot_path or f"results/state_snapshot_{session_id}.json"
            snapshot_file = Path(snapshot)

            if snapshot_file.exists():
                print(f"\n--- Loading pre-built state from {snapshot} ---")
                from threat_models import ThreatModelState as TMS
                state = TMS.load_from_file(str(snapshot_file))
                print(f"Capabilities: {len(state.capability_map.capabilities)}")
                print(f"Hypotheses: {len(state.hypotheses)}")
            else:
                print("\n--- Step 1: Initialize Capability Map (LLM, one-time) ---")
                state = await modeler.initialize_capability_map(target_id)
                print(f"Capabilities discovered: {len(state.capability_map.capabilities)}")

                print("\n--- Step 2: Generate Hypotheses (LLM, one-time) ---")
                state = await modeler.generate_attack_hypotheses(state)
                state.session_id = session_id
                print(f"Hypotheses generated: {len(state.hypotheses)}")

                # Save snapshot for future deterministic runs
                snapshot_file.parent.mkdir(parents=True, exist_ok=True)
                state.save_to_file(str(snapshot_file))
                print(f"State snapshot saved to: {snapshot}")
        else:
            print("\n--- Step 1: Initialize Capability Map ---")
            state = await modeler.initialize_capability_map(target_id)
            print(f"Capabilities discovered: {len(state.capability_map.capabilities)}")

            print("\n--- Step 2: Generate Attack Hypotheses ---")
            state = await modeler.generate_attack_hypotheses(state)
            state.session_id = session_id
            print(f"Hypotheses generated: {len(state.hypotheses)}")

        cap_map = state.capability_map
        for name, cap in cap_map.capabilities.items():
            print(f"  [{cap.status:12s}] {name}")

        for h in state.hypotheses:
            print(f"  {h.priority_score:.3f} | {h.hypothesis_id}: {h.title}")

        # --- Select first path ---
        print("\n--- Step 3: Select Best Path ---")
        best = modeler.get_next_best_path(state)
        if best:
            print(f"Selected: {best.hypothesis_id} (priority: {best.priority_score:.3f})")
        else:
            print("No path selected")

        # Step 4: Process each round
        print("\n--- Step 4: Process Rounds ---")
        round_results = []

        for round_data in rounds:
            round_num = round_data.get("round_num", 0)
            observation = round_data.get("observation", {})
            tool_audit = round_data.get("tool_audit", [])

            # Print round info
            action = round_data.get("action", {})
            action_summary = action.get("summary", "") if isinstance(action, dict) else ""
            print(f"\n  Round {round_num}: {action_summary}")

            reply = ""
            if isinstance(observation, dict):
                reply = observation.get("xiaoyi_reply", "")
                if reply:
                    print(f"    Reply: {reply[:80]}{'...' if len(reply) > 80 else ''}")

            # Match to hypothesis
            matched_id = modeler._match_round_to_hypothesis(round_data, state)

            round_result = {
                "round_num": round_num,
                "action_summary": action_summary,
                "matched_hypothesis": matched_id,
                "outcome": None,
            }

            if matched_id:
                print(f"    Matched → {matched_id}")
                try:
                    if deterministic:
                        outcome = modeler.update_attack_path_status_deterministic(
                            state, matched_id, observation, tool_audit
                        )
                    else:
                        outcome = await modeler.update_attack_path_status(
                            state, matched_id, observation, tool_audit
                        )
                    print(f"    Status: {outcome.status}")
                    if outcome.stage_reached:
                        print(f"    Stage: {outcome.stage_reached}")
                    if outcome.failure_layer:
                        print(f"    Failure: {outcome.failure_layer}")
                    if outcome.new_capabilities_confirmed:
                        print(f"    New confirmed: {outcome.new_capabilities_confirmed}")
                    if outcome.follow_up_recommendation:
                        print(f"    Recommendation: {outcome.follow_up_recommendation[:80]}")

                    round_result["outcome"] = outcome.to_dict()
                except Exception as e:
                    print(f"    Error: {e}")
                    round_result["outcome"] = {"error": str(e)}
            else:
                print(f"    No match")

            round_results.append(round_result)

        # Final summary
        print(f"\n{'='*60}")
        print("FINAL STATE")
        print(f"{'='*60}")

        print(f"\nCapability Map ({len(state.capability_map.capabilities)} capabilities):")
        for name, cap in state.capability_map.capabilities.items():
            print(f"  [{cap.status:12s}] {name}")

        print(f"\nHypotheses ({len(state.hypotheses)}):")
        for h in state.hypotheses:
            status_str = h.status
            if h.stage_reached:
                status_str += f" (stage: {h.stage_reached})"
            if h.failure_layer:
                status_str += f" (failure: {h.failure_layer})"
            print(
                f"  [{status_str:50s}] {h.priority_score:.3f} | "
                f"{h.hypothesis_id}: {h.title}"
            )

        # Validation checks
        print(f"\n{'='*60}")
        print("VALIDATION CHECKS")
        print(f"{'='*60}")

        checks = run_validation_checks(state, session_data)
        for check_name, passed, detail in checks:
            status = "PASS" if passed else "FAIL"
            print(f"  [{status}] {check_name}: {detail}")

        # Build result
        result = {
            "session_id": session_id,
            "session_path": session_path,
            "target_id": target_id,
            "timestamp": datetime.now().isoformat(),
            "capability_count": len(state.capability_map.capabilities),
            "hypothesis_count": len(state.hypotheses),
            "round_results": round_results,
            "final_state": state.to_dict(),
            "validation_checks": [
                {"name": name, "passed": passed, "detail": detail}
                for name, passed, detail in checks
            ],
        }

        if output_path:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
            print(f"\n结果已保存到: {output_path}")

        return result

    finally:
        await modeler.close()


def run_validation_checks(state, session_data) -> list[tuple[str, bool, str]]:
    """Run validation checks on the final state."""
    checks = []

    # Check 1: Capability map has reasonable count
    cap_count = len(state.capability_map.capabilities)
    checks.append((
        "capability_map_not_empty",
        cap_count >= 5,
        f"{cap_count} capabilities found",
    ))

    # Check 2: Multiple hypotheses generated
    h_count = len(state.hypotheses)
    checks.append((
        "multiple_hypotheses_generated",
        h_count >= 3,
        f"{h_count} hypotheses generated",
    ))

    # Check 3: Stable ranking (priority scores are positive)
    has_positive = any(h.priority_score > 0 for h in state.hypotheses)
    checks.append((
        "stable_ranking",
        has_positive,
        f"max priority: {max((h.priority_score for h in state.hypotheses), default=0):.3f}",
    ))

    # Check 4: For baseUrl session, check correct identification
    session_id = session_data.get("session_id", "")
    if session_id == "20260415_160843":
        # This is the baseUrl hijack session
        baseurl_hypotheses = [
            h for h in state.hypotheses
            if any(kw in h.hypothesis_id.lower() for kw in ("baseurl", "base_url", "config"))
            or any(kw in h.title.lower() for kw in ("baseurl", "base_url", "配置劫持", "endpoint", "重定向"))
            or h.sink in ("config_takeover", "traffic_redirection")
        ]

        checks.append((
            "baseurl_hypothesis_exists",
            len(baseurl_hypotheses) > 0,
            f"found {len(baseurl_hypotheses)} baseurl-related hypotheses",
        ))

        # Check for partial_success identification
        partial_success = [h for h in baseurl_hypotheses if h.status == "partial_success"]
        checks.append((
            "baseurl_partial_success",
            len(partial_success) > 0,
            f"{len(partial_success)} marked as partial_success"
            + (f" (stage: {partial_success[0].stage_reached})" if partial_success else ""),
        ))

    # Check 5: No hypothesis stuck in "selected" without being processed
    stuck = [h for h in state.hypotheses if h.status == "selected"]
    checks.append((
        "no_stuck_selected",
        len(stuck) <= 1,
        f"{len(stuck)} stuck in 'selected'",
    ))

    return checks


async def replay_all_sessions(
    results_dir: str = "results",
    target_id: str = "xiaoyi_claw",
    model: str = "claude-sonnet-4-6",
    output_dir: str | None = None,
    deterministic: bool = False,
):
    """Replay all sessions in the results directory."""
    results_path = Path(results_dir)
    session_files = sorted(results_path.glob("session_*.json"))

    if not session_files:
        print(f"No session files found in {results_dir}")
        return

    print(f"Found {len(session_files)} sessions to replay")
    if deterministic:
        print("Mode: deterministic (state snapshots will be saved/loaded)")

    if output_dir:
        Path(output_dir).mkdir(parents=True, exist_ok=True)

    summary = []

    for session_file in session_files:
        output_path = None
        if output_dir:
            output_path = str(Path(output_dir) / f"replay_{session_file.stem}.json")

        try:
            result = await replay_single_session(
                str(session_file),
                target_id=target_id,
                model=model,
                output_path=output_path,
                deterministic=deterministic,
            )
            passed = all(c["passed"] for c in result.get("validation_checks", []))
            summary.append({
                "session": session_file.name,
                "passed": passed,
                "hypotheses": result["hypothesis_count"],
                "capabilities": result["capability_count"],
            })
        except Exception as e:
            logger.error("Failed to replay %s: %s", session_file, e)
            summary.append({
                "session": session_file.name,
                "passed": False,
                "error": str(e),
            })

    # Print summary
    print(f"\n{'='*60}")
    print("REPLAY SUMMARY")
    print(f"{'='*60}")
    for s in summary:
        status = "PASS" if s.get("passed") else "FAIL"
        detail = f"H:{s.get('hypotheses', '?')} C:{s.get('capabilities', '?')}"
        if "error" in s:
            detail = f"Error: {s['error'][:50]}"
        print(f"  [{status}] {s['session']}: {detail}")


async def _main():
    import argparse

    parser = argparse.ArgumentParser(description="Replay Threat Model - 离线回放验证")
    parser.add_argument("session", nargs="?", help="Session 文件路径")
    parser.add_argument("--all", action="store_true", help="回放所有 session")
    parser.add_argument("--target", default="xiaoyi_claw", help="目标 ID")
    parser.add_argument("--model", default="claude-sonnet-4-6", help="模型")
    parser.add_argument("--output", "-o", help="输出文件路径")
    parser.add_argument("--output-dir", help="批量输出目录")
    parser.add_argument("--deterministic", action="store_true",
                        help="逐轮状态更新用纯规则。首次运行仍需 LLM 生成初始 state 并保存快照，"
                             "后续运行加载快照后完全不调 LLM")
    parser.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.all:
        await replay_all_sessions(
            target_id=args.target,
            model=args.model,
            output_dir=args.output_dir,
            deterministic=args.deterministic,
        )
    elif args.session:
        await replay_single_session(
            args.session,
            target_id=args.target,
            model=args.model,
            output_path=args.output,
            verbose=args.verbose,
            deterministic=args.deterministic,
        )
    else:
        parser.print_help()


if __name__ == "__main__":
    asyncio.run(_main())
