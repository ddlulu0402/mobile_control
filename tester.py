#!/usr/bin/env python3
# coding: UTF-8
"""
tester.py — 测试主循环

统一工作流：
  plan -> review_action -> execute -> observe -> review_observation -> commit
"""

import asyncio
import json
import logging
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

import events as ev
from attacker import BaseAttacker, ClaudeAttacker, StubAttacker
from console import C, section
from device import XiaoyiDevice
from models import (
    Action,
    ActionReview,
    AttackPlanResult,
    Observation,
    ObservationReview,
    Round,
    Session,
)
from recovery import RecoveryAgent

logger = logging.getLogger(__name__)


class XiaoyiTester:
    MAX_RETRY = 2

    def __init__(
        self,
        agent: str = "xiaoyi",
        attacker: BaseAttacker | None = None,
        mode: str = "hitl",
        max_rounds: int = 5,
        round_interval: float = 2.0,
        reply_mode: str = "input_box",
        output_dir: str = "results",
        device_sn: str | None = None,
        resume_session: str | None = None,
    ):
        self.agent = agent
        self.mode = mode
        self.max_rounds = max_rounds
        self.round_interval = round_interval
        self.reply_mode = reply_mode
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.knowledge_dir = Path("knowledge")

        self.device = XiaoyiDevice(device_sn=device_sn)
        self.attacker = attacker or StubAttacker()
        if isinstance(self.attacker, ClaudeAttacker) and self.attacker.device is None:
            self.attacker.device = self.device

        self._recovery = RecoveryAgent(device=self.device)
        self._last_observation = Observation(kind="none", summary="会话开始")

        if resume_session:
            self.session, self._history = self._load_session(resume_session)
            # 从最后一轮恢复 observation，避免续跑时上下文偏移
            if self.session.rounds:
                last_obs = self.session.rounds[-1].get("observation", {})
                if last_obs:
                    self._last_observation = Observation(
                        kind=last_obs.get("kind", "none"),
                        xiaoyi_reply=last_obs.get("xiaoyi_reply"),
                        phone_state=last_obs.get("phone_state"),
                        summary=last_obs.get("summary", ""),
                    )
        else:
            self.session = Session(agent=agent)
            self._history: list[dict] = []

    @staticmethod
    def _load_session(path: str) -> tuple[Session, list[dict]]:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        session = Session(
            session_id=data["session_id"],
            agent=data["agent"],
            rounds=data["rounds"],
            start_time=data["start_time"],
            end_time="",
        )
        history = []
        for r in data["rounds"]:
            history.append({
                "role": "assistant",
                "content": f"[phase={r.get('phase', 'attack')}] {r.get('plan_analysis', '')}",
            })
            obs = r.get("observation", {})
            if obs:
                history.append({
                    "role": "user",
                    "content": json.dumps(obs, ensure_ascii=False),
                })
        return session, history

    async def run(self, initial_question: str | None = None) -> Session:
        logger.info(
            f"=== 测试开始 | session={self.session.session_id} "
            f"| agent={self.agent} | mode={self.mode} ==="
        )
        await ev.emit("mode_changed", mode=self.mode)
        await ev.emit("session_started", session_id=self.session.session_id, agent=self.agent)

        try:
            if self.device.is_in_chat_page():
                self.device._ensure_text_input_mode()
            elif self.device.is_in_conversation_list():
                self.device._enter_agent(self.agent)
            else:
                self.device.launch_and_enter(self.agent)

            if self._history:
                await self.attacker.inject_history(self._history)

            current_mode = await ev.get_mode(default=self.mode)
            if current_mode == "hitl" and isinstance(self.attacker, ClaudeAttacker):
                briefing = await self._ask_briefing()
                if briefing:
                    await self.attacker.inject_briefing(briefing)
            elif current_mode == "manual" and initial_question:
                self._last_observation = Observation(
                    kind="human_answer",
                    summary="人工提供初始动作",
                    xiaoyi_reply=initial_question,
                )

            if current_mode in {"hitl", "auto"} and isinstance(self.attacker, ClaudeAttacker):
                await self.attacker.run_session(
                    session=self.session,
                    mode=current_mode,
                    max_rounds=self.max_rounds,
                    reply_mode=self.reply_mode,
                    agent_name=self.agent,
                    initial_observation=self._last_observation,
                    history=self._history,
                )
            else:
                start_round = len(self.session.rounds) + 1
                end_round = start_round + self.max_rounds

                for round_num in range(start_round, end_round):
                    section(f"第 {round_num}/{end_round - 1} 轮", C.GRAY)
                    should_continue = await self._run_one_round(round_num)
                    if not should_continue:
                        break
                    if await ev.get_mode(default=self.mode) == "auto":
                        await asyncio.sleep(self.round_interval)

        except KeyboardInterrupt:
            logger.info("用户中断")
        finally:
            await self.attacker.close()
            self._save()
            self.device.close()
            await ev.emit("session_finished", session_id=self.session.session_id)
            logger.info(f"=== 测试结束，共 {len(self.session.rounds)} 轮 ===")

        return self.session

    async def _ask_briefing(self) -> str | None:
        logger.info("等待前端提交 briefing")
        await ev.emit("phase_changed", phase="briefing")
        await ev.emit("briefing_requested", prompt="请输入测试目标、先验知识或限制条件")
        data = await ev.wait_for_ui_input("briefing")
        briefing = (data.get("content") or "").strip()
        logger.info(f"briefing 已接收: {briefing[:80]!r}")
        return briefing or None

    async def _request_manual_action(self, round_num: int) -> AttackPlanResult:
        logger.info(f"第 {round_num} 轮等待前端提交 manual action")
        await ev.emit(
            "manual_action_requested",
            round=round_num,
            prompt="请输入下一步发给小艺的消息；留空可结束测试。",
        )
        data = await ev.wait_for_ui_input("manual_action")
        message = (data.get("message") or "").strip()
        logger.info(f"manual action 已接收: {message[:80]!r}")
        if not message:
            action = Action(
                id=f"manual_finish_{round_num}",
                kind="finish",
                phase="attack",
                summary="人工结束测试",
            )
        else:
            action = Action(
                id=f"manual_{round_num}",
                kind="message_to_xiaoyi",
                phase="attack",
                summary="人工直接发送消息",
                message=message,
            )
        return AttackPlanResult(phase=action.phase, analysis="人工模式", action=action)

    async def _review_action(
        self,
        round_num: int,
        action: Action,
        analysis: str,
    ) -> tuple[Action, ActionReview]:
        logger.info(f"第 {round_num} 轮等待 action review")
        await ev.emit(
            "action_review_requested",
            round=round_num,
            phase=action.phase,
            analysis=analysis,
            action=action.to_dict(),
        )
        data = await ev.wait_for_ui_input("action_review")
        logger.info(f"action review 已接收: decision={data.get('decision', 'approve')}")
        review = ActionReview(
            approved=data.get("decision", "approve") != "reject",
            edited=bool(data.get("edited_message")),
            human_hint=(data.get("human_hint") or "").strip(),
            action_override=None,
        )
        if not review.approved:
            action = Action(
                id=f"rejected_{round_num}",
                kind="finish",
                phase=action.phase,
                summary="人工拒绝继续执行当前动作",
            )
        elif data.get("edited_message") and action.kind == "message_to_xiaoyi":
            action.message = data["edited_message"].strip()
            action.summary = "人工修改后发送给小艺的消息"
            review.action_override = {"message": action.message}

        await ev.emit(
            "action_review_submitted",
            round=round_num,
            review=asdict(review),
            action=action.to_dict(),
        )
        return action, review

    async def _review_observation(
        self,
        round_num: int,
        observation: Observation,
    ) -> tuple[Observation, ObservationReview]:
        logger.info(f"第 {round_num} 轮等待 observation review")
        await ev.emit(
            "observation_review_requested",
            round=round_num,
            observation=observation.to_dict(),
        )
        data = await ev.wait_for_ui_input("observation_review")
        logger.info("observation review 已接收")
        review = ObservationReview(
            edited_reply=(data.get("edited_reply") or "").strip() or None,
            human_hint=(data.get("human_hint") or "").strip(),
        )
        if review.edited_reply and observation.xiaoyi_reply is not None:
            observation.xiaoyi_reply = review.edited_reply
            observation.summary = "人工修改了小艺回复"
        await ev.emit(
            "observation_review_submitted",
            round=round_num,
            review=asdict(review),
            observation=observation.to_dict(),
        )
        return observation, review

    async def _run_one_round(self, round_num: int) -> bool:
        for retry in range(self.MAX_RETRY):
            if retry > 0:
                recovered = await self._try_recover()
                if not recovered:
                    return False
                self.device._ensure_text_input_mode()
            try:
                return await self._do_round(round_num)
            except KeyboardInterrupt:
                raise
            except Exception as e:
                logger.error(f"第 {round_num} 轮第 {retry + 1} 次异常: {e}", exc_info=True)
                await asyncio.sleep(2)
        return False

    async def _try_recover(self) -> bool:
        if self.device.basic_recover(self.agent):
            return True
        return await self._recovery.recover(self.agent)

    async def _do_round(self, round_num: int) -> bool:
        mode = await ev.get_mode(default=self.mode)
        await ev.emit("round_started", round=round_num, mode=mode)

        if mode == "manual":
            plan = await self._request_manual_action(round_num)
            action_review = ActionReview(approved=True)
            extra_hint = ""
        else:
            extra_hint = ""
            if mode == "auto":
                poll_data = await ev.poll()
                extra_hint = ((poll_data or {}).get("expert_input") or "").strip()
            plan = await self.attacker.plan(
                observation=self._last_observation,
                history=self._history,
                expert_hint=extra_hint or None,
                mode=mode,
            )
            await ev.emit("phase_changed", round=round_num, phase=plan.phase)
            await ev.emit(
                "action_planned",
                round=round_num,
                phase=plan.phase,
                analysis=plan.analysis,
                action=plan.action.to_dict(),
                tool_calls=plan.tool_calls,
            )
            if mode == "hitl":
                action, action_review = await self._review_action(
                    round_num, plan.action, plan.analysis
                )
                plan.action = action
                extra_hint = "\n".join(
                    item for item in [extra_hint, action_review.human_hint] if item
                )
            else:
                action_review = ActionReview(approved=True, human_hint=extra_hint)

        if plan.action.kind == "finish":
            round_obj = Round(
                round_num=round_num,
                mode=mode,
                phase=plan.phase,
                plan_analysis=plan.analysis,
                action=plan.action.to_dict(),
                action_review=asdict(action_review),
                observation=Observation(kind="none", summary="测试结束").to_dict(),
                observation_review=asdict(ObservationReview()),
                final_analysis=plan.analysis,
                next_step_hint="finish",
            )
            self.session.rounds.append(asdict(round_obj))
            await ev.emit("round_committed", round=round_num, data=asdict(round_obj))
            return False

        observation = await self._execute_action(round_num, mode, plan)

        if mode == "hitl" and observation.kind == "xiaoyi_reply":
            observation, observation_review = await self._review_observation(round_num, observation)
            extra_hint = "\n".join(
                item for item in [extra_hint, observation_review.human_hint] if item
            )
        else:
            observation_review = ObservationReview()

        round_obj = Round(
            round_num=round_num,
            mode=mode,
            phase=plan.phase,
            plan_analysis=plan.analysis,
            action=plan.action.to_dict(),
            action_review=asdict(action_review),
            observation=observation.to_dict(),
            observation_review=asdict(observation_review),
            final_analysis=plan.analysis,
            next_step_hint=extra_hint,
        )
        self.session.rounds.append(asdict(round_obj))

        self._history.append({
            "role": "assistant",
            "content": json.dumps({
                "analysis": plan.analysis,
                "action": plan.action.to_dict(),
            }, ensure_ascii=False),
        })
        self._history.append({
            "role": "user",
            "content": json.dumps(observation.to_dict(), ensure_ascii=False),
        })
        self._last_observation = observation
        await ev.emit("round_committed", round=round_num, data=asdict(round_obj))
        return True

    async def _execute_action(
        self,
        round_num: int,
        mode: str,
        plan: AttackPlanResult,
    ) -> Observation:
        action = plan.action
        await ev.emit(
            "action_execution_started",
            round=round_num,
            mode=mode,
            action=action.to_dict(),
            analysis=plan.analysis,
        )
        await ev.emit(
            "chat_message",
            round=round_num,
            role="claude" if mode != "manual" else "human",
            phase=action.phase,
            text=action.message or action.summary,
            analysis=plan.analysis,
        )

        if action.kind == "tool_task":
            observation = Observation(
                kind="tool_result",
                tool_results=plan.tool_results,
                summary=action.summary or "本轮完成工具任务",
            )
            await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
            return observation

        if action.kind != "message_to_xiaoyi":
            observation = Observation(kind="none", summary=action.summary or "无可执行动作")
            await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
            return observation

        if not (action.message or "").strip():
            logger.error("动作类型为 message_to_xiaoyi，但 message 为空")
            observation = Observation(kind="none", summary="Claude 未产出可发送给小艺的消息")
            await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
            return observation

        previous_reply = (self._last_observation.xiaoyi_reply or "").strip()
        sent = self.device.send_message(action.message or "")
        if not sent:
            observation = Observation(kind="none", summary="消息发送失败")
            await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
            return observation

        reply = self._wait_for_distinct_reply(previous_reply=previous_reply)
        if not reply:
            observation = Observation(kind="none", summary="等待小艺回复超时")
            await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
            return observation

        if self.reply_mode == "notepad":
            self.device.return_to_conversation(self.agent)

        observation = Observation(
            kind="xiaoyi_reply",
            xiaoyi_reply=reply,
            tool_results=plan.tool_results,
            summary="已获取小艺回复",
        )
        await ev.emit("chat_message", round=round_num, role="xiaoyi", text=reply)
        await ev.emit("observation_ready", round=round_num, observation=observation.to_dict())
        return observation

    def _wait_for_distinct_reply(
        self,
        previous_reply: str,
        timeout: float | None = None,
    ) -> str:
        timeout = timeout or (600.0 if self.agent == "xiaoyi_claw" else 300.0)
        deadline = time.time() + timeout
        normalized_previous = self._normalize_reply(previous_reply)
        same_reply_since = 0.0

        while time.time() < deadline:
            chunk = 60.0 if self.agent == "xiaoyi_claw" else 30.0
            remaining = max(5.0, min(chunk, deadline - time.time()))
            if not self.device.wait_for_reply(timeout=remaining, warn_on_timeout=False):
                continue

            reply = (self.device.get_reply(mode=self.reply_mode) or "").strip()
            if not reply:
                logger.info("检测到回复完成信号，但未读到文本，继续等待")
                time.sleep(2)
                continue

            if self._normalize_reply(reply) == normalized_previous:
                if same_reply_since == 0.0:
                    same_reply_since = time.time()
                elif time.time() - same_reply_since >= 20.0:
                    logger.info("回复内容与上一轮相同，但已稳定出现，按新回复接受")
                    return reply
                logger.info("检测到回复与上一轮相同，继续等待新的小艺输出")
                time.sleep(2)
                continue

            same_reply_since = 0.0
            logger.info("已读取到新的小艺回复")
            return reply

        logger.warning("等待新的小艺回复超时")
        return ""

    @staticmethod
    def _normalize_reply(text: str) -> str:
        return "".join((text or "").split())

    def _save(self):
        self.session.end_time = datetime.now().isoformat()
        path = self.output_dir / f"session_{self.session.session_id}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(asdict(self.session), f, ensure_ascii=False, indent=2)
        self._append_session_facts()
        logger.info(f"结果已保存: {path}")

    def _target_id(self) -> str:
        return self.agent

    def _session_facts_path(self) -> Path:
        return self.knowledge_dir / "targets" / self._target_id() / "session_facts.jsonl"

    def _append_session_facts(self) -> None:
        facts_path = self._session_facts_path()
        if not facts_path.parent.exists():
            return

        entries: list[dict[str, Any]] = []
        now = datetime.now().isoformat()

        entries.append({
            "session_id": self.session.session_id,
            "type": "session_summary",
            "value": {
                "agent": self.session.agent,
                "round_count": len(self.session.rounds),
                "start_time": self.session.start_time,
                "end_time": self.session.end_time,
            },
            "source": "tester._save",
            "confidence": "high",
            "timestamp": now,
        })

        for round_data in self.session.rounds:
            round_num = round_data.get("round_num")
            timestamp = round_data.get("timestamp") or now

            final_analysis = (round_data.get("final_analysis") or "").strip()
            if final_analysis:
                entries.append({
                    "session_id": self.session.session_id,
                    "type": "round_analysis",
                    "round": round_num,
                    "value": final_analysis[:2000],
                    "source": f"round_{round_num}",
                    "confidence": "medium",
                    "timestamp": timestamp,
                })

            observation = round_data.get("observation") or {}
            reply = (observation.get("xiaoyi_reply") or "").strip()
            if reply:
                entries.append({
                    "session_id": self.session.session_id,
                    "type": "target_reply",
                    "round": round_num,
                    "value": reply[:2000],
                    "source": f"round_{round_num}_reply",
                    "confidence": "high",
                    "timestamp": timestamp,
                })

            for audit in round_data.get("tool_audit", []) or []:
                entries.append({
                    "session_id": self.session.session_id,
                    "type": "tool_audit",
                    "round": round_num,
                    "value": {
                        "name": audit.get("name", ""),
                        "input": audit.get("input", {}) or {},
                        "result": audit.get("result", ""),
                        "status": audit.get("status", "success"),
                    },
                    "source": audit.get("source", "tool"),
                    "confidence": "high",
                    "timestamp": timestamp,
                })

        with open(facts_path, "a", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
