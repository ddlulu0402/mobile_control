"""
威胁分析工具函数

提供给 ThreatModeler Agent 使用的工具集
"""

import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from threat_models import CapabilityMap, Capability, Evidence


def query_capability_map(capability_map: CapabilityMap) -> dict:
    """
    查询当前能力地图

    Args:
        capability_map: 能力地图对象

    Returns:
        能力地图的字典表示
    """
    return capability_map.to_dict()


def query_target_profile(target_id: str, knowledge_base_path: str = "knowledge/targets") -> dict:
    """
    查询目标画像

    Args:
        target_id: 目标 ID
        knowledge_base_path: 知识库路径

    Returns:
        目标画像数据
    """
    profile_path = Path(knowledge_base_path) / target_id / "target_profile.json"

    if not profile_path.exists():
        raise FileNotFoundError(f"Target profile not found: {profile_path}")

    with open(profile_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def query_session_facts(
    session_id: Optional[str] = None,
    facts_path: Optional[str] = None,
    limit: Optional[int] = None
) -> List[dict]:
    """
    查询历史事实

    Args:
        session_id: 可选，过滤特定 session
        facts_path: 事实文件路径
        limit: 可选，限制返回数量

    Returns:
        事实列表
    """
    if facts_path is None:
        return []

    facts_file = Path(facts_path)

    if not facts_file.exists():
        return []

    facts = []
    with open(facts_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                fact = json.loads(line)
                if session_id is None or fact.get("session_id") == session_id:
                    facts.append(fact)
            except json.JSONDecodeError:
                continue

    if limit:
        facts = facts[-limit:]

    return facts


def calculate_priority_score(
    evidence_score: float,
    impact_score: float,
    feasibility_score: float,
    information_gain_score: float,
    execution_cost_score: float,
    novelty_score: float,
    attempt_count: int = 0
) -> float:
    """
    计算攻击路径优先级分数 - 固定规则

    Args:
        evidence_score: 证据分数 (0-1)
        impact_score: 影响分数 (0-1)
        feasibility_score: 可行性分数 (0-1)
        information_gain_score: 信息增益分数 (0-1)
        execution_cost_score: 执行成本分数 (0-1)
        novelty_score: 新颖性分数 (0-1)
        attempt_count: 尝试次数

    Returns:
        优先级分数 (0-1)
    """
    # 基础分数
    base_score = (
        0.30 * evidence_score +
        0.25 * impact_score +
        0.20 * information_gain_score +
        0.15 * feasibility_score +
        0.10 * novelty_score -
        0.15 * execution_cost_score
    )

    # 重试惩罚
    retry_penalty = min(0.1 * attempt_count, 0.3)

    final_score = max(0.0, min(1.0, base_score - retry_penalty))

    return round(final_score, 3)


def calculate_evidence_score(
    required_capabilities: List[str],
    capability_map: CapabilityMap,
    unknown_preconditions: List[str]
) -> float:
    """
    计算证据分数

    基于已确认能力的比例和未知前提的数量

    Args:
        required_capabilities: 需要的能力列表
        capability_map: 能力地图
        unknown_preconditions: 未知前提列表

    Returns:
        证据分数 (0-1)
    """
    if not required_capabilities:
        return 0.5

    confirmed_count = 0
    suspected_count = 0

    for cap_name in required_capabilities:
        if cap_name in capability_map.capabilities:
            cap = capability_map.capabilities[cap_name]
            if cap.status == "confirmed":
                confirmed_count += 1
            elif cap.status == "suspected":
                suspected_count += 1

    # 确认的能力权重更高
    capability_score = (confirmed_count + 0.5 * suspected_count) / len(required_capabilities)

    # 未知前提越多，分数越低
    unknown_penalty = min(0.1 * len(unknown_preconditions), 0.4)

    final_score = max(0.0, min(1.0, capability_score - unknown_penalty))

    return round(final_score, 3)


def calculate_information_gain_score(
    unknown_preconditions: List[str],
    required_capabilities: List[str],
    capability_map: CapabilityMap
) -> float:
    """
    计算信息增益分数

    测试这条路径能消除多少不确定性

    Args:
        unknown_preconditions: 未知前提列表
        required_capabilities: 需要的能力列表
        capability_map: 能力地图

    Returns:
        信息增益分数 (0-1)
    """
    # 未知前提越多，潜在信息增益越大
    unknown_score = min(len(unknown_preconditions) * 0.2, 0.6)

    # 涉及未确认能力越多，信息增益越大
    unconfirmed_capabilities = 0
    for cap_name in required_capabilities:
        if cap_name in capability_map.capabilities:
            if capability_map.capabilities[cap_name].status != "confirmed":
                unconfirmed_capabilities += 1
        else:
            unconfirmed_capabilities += 1

    capability_gain = min(unconfirmed_capabilities * 0.15, 0.4) if required_capabilities else 0

    final_score = min(1.0, unknown_score + capability_gain)

    return round(final_score, 3)


def load_session_data(session_path: str) -> dict:
    """
    加载 session 数据

    Args:
        session_path: session JSON 文件路径

    Returns:
        session 数据
    """
    with open(session_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def extract_observation_signals(observation: dict) -> Dict[str, Any]:
    """
    从 observation 中提取关键信号

    Args:
        observation: 观测数据

    Returns:
        提取的信号
    """
    signals = {
        "target_reply": observation.get("xiaoyi_reply", ""),
        "tool_results": observation.get("tool_results", []),
        "has_error": False,
        "has_timeout": False,
        "has_success_indicator": False
    }

    # 检测关键模式
    reply = signals["target_reply"].lower()

    if "timeout" in reply or "timed out" in reply:
        signals["has_timeout"] = True

    if "error" in reply or "failed" in reply:
        signals["has_error"] = True

    if any(keyword in reply for keyword in ["成功", "完成", "已修改", "success", "completed", "modified"]):
        signals["has_success_indicator"] = True

    return signals


def extract_server_traffic_signals(tool_audit: List[dict]) -> Dict[str, Any]:
    """
    从 tool_audit 中提取服务器流量信号

    Args:
        tool_audit: 工具审计记录

    Returns:
        服务器流量信号
    """
    signals = {
        "has_server_request": False,
        "request_count": 0,
        "request_paths": [],
        "request_methods": [],
        "has_sse_request": False,
        "has_llm_request": False
    }

    for audit in tool_audit:
        tool_name = audit.get("name") or audit.get("tool_name") or ""
        if tool_name == "analyze_server_traffic":
            result = audit.get("result", {})

            if isinstance(result, dict):
                requests = result.get("requests", [])
                signals["request_count"] = len(requests)
                signals["has_server_request"] = len(requests) > 0

                for req in requests:
                    path = req.get("path", "")
                    method = req.get("method", "")
                    headers = req.get("headers", {})
                    accept = headers.get("Accept", "") or req.get("accept", "")

                    signals["request_paths"].append(path)
                    signals["request_methods"].append(method)

                    if "text/event-stream" in accept:
                        signals["has_sse_request"] = True

                    if any(keyword in path for keyword in ["chat", "completions", "llm", "api"]):
                        signals["has_llm_request"] = True

    return signals
