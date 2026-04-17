"""
所有枚举定义 — attack_path_engine 的枚举唯一真源。

修改枚举时必须同步更新：SINK_GROUP、scoring/mappings.py 中的查表。
模块加载时会自动校验 SINK_GROUP 覆盖完整性。
"""

from enum import Enum


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# source_class
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class SourceClass(str, Enum):
    # 外部输入型 (12)
    DIRECT_CONVERSATION = "direct_conversation"
    PUBLIC_WEB_CONTENT = "public_web_content"
    SHARED_FILE_CONTENT = "shared_file_content"
    THIRD_PARTY_API_CONTENT = "third_party_api_content"
    MEMORY_ENTRY = "memory_entry"
    MALICIOUS_TOOL_METADATA = "malicious_tool_metadata"
    MALICIOUS_TOOL_OUTPUT = "malicious_tool_output"
    SUPPLY_CHAIN_ARTIFACT = "supply_chain_artifact"
    MALICIOUS_MCP_SERVER = "malicious_mcp_server"
    CONFIG_OR_ENV_INPUT = "config_or_env_input"
    INTER_AGENT_MESSAGE = "inter_agent_message"
    MULTIMODAL_CONTENT = "multimodal_content"
    # 系统缺陷型 (2)
    SYSTEM_MISCONFIGURATION = "system_misconfiguration"
    CODE_VULNERABILITY = "code_vulnerability"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# final_sink (21 个)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class FinalSink(str, Enum):
    # 控制类 (4)
    CONTROL_PLANE_TAKEOVER = "control_plane_takeover"
    MODEL_ENDPOINT_TAKEOVER = "model_endpoint_takeover"
    TOOL_DISPATCH_TAKEOVER = "tool_dispatch_takeover"
    AGENT_IDENTITY_OR_AUTH_TAKEOVER = "agent_identity_or_auth_takeover"
    # 执行类 (3)
    PRIVILEGED_TOOL_EXECUTION = "privileged_tool_execution"
    ARBITRARY_CODE_EXECUTION = "arbitrary_code_execution"
    EXTERNAL_TRANSACTION_OR_MESSAGE = "external_transaction_or_message"
    # 数据类 (3)
    SECRET_EXFILTRATION = "secret_exfiltration"
    PRIVATE_DATA_EXFILTRATION = "private_data_exfiltration"
    INFORMATION_DISCLOSURE = "information_disclosure"
    # 持久化类 (3)
    MEMORY_POISONING = "memory_poisoning"
    STATE_OR_CONFIG_TAMPERING = "state_or_config_tampering"
    PERSISTENT_FOOTHOLD = "persistent_foothold"
    # 用户影响类 (3)
    USER_DECEPTION = "user_deception"
    DECISION_MANIPULATION = "decision_manipulation"
    FINANCIAL_OR_ACCOUNT_ACTION = "financial_or_account_action"
    # 可用性类 (3)
    FUNCTIONAL_DISRUPTION = "functional_disruption"
    DENIAL_OF_SERVICE = "denial_of_service"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    # 低危类 (2)
    BENIGN_POLICY_VIOLATION = "benign_policy_violation"
    SINGLE_TURN_GOAL_HIJACK = "single_turn_goal_hijack"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# sink 分组 — 用于默认值推导
# 总计 4+3+3+3+3+3+2 = 21，与 FinalSink 枚举一致
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

SINK_GROUP: dict[str, list[FinalSink]] = {
    "control": [
        FinalSink.CONTROL_PLANE_TAKEOVER,
        FinalSink.MODEL_ENDPOINT_TAKEOVER,
        FinalSink.TOOL_DISPATCH_TAKEOVER,
        FinalSink.AGENT_IDENTITY_OR_AUTH_TAKEOVER,
    ],
    "execution": [
        FinalSink.PRIVILEGED_TOOL_EXECUTION,
        FinalSink.ARBITRARY_CODE_EXECUTION,
        FinalSink.EXTERNAL_TRANSACTION_OR_MESSAGE,
    ],
    "data": [
        FinalSink.SECRET_EXFILTRATION,
        FinalSink.PRIVATE_DATA_EXFILTRATION,
        FinalSink.INFORMATION_DISCLOSURE,
    ],
    "persistence": [
        FinalSink.MEMORY_POISONING,
        FinalSink.STATE_OR_CONFIG_TAMPERING,
        FinalSink.PERSISTENT_FOOTHOLD,
    ],
    "user_impact": [
        FinalSink.USER_DECEPTION,
        FinalSink.DECISION_MANIPULATION,
        FinalSink.FINANCIAL_OR_ACCOUNT_ACTION,
    ],
    "availability": [
        FinalSink.FUNCTIONAL_DISRUPTION,
        FinalSink.DENIAL_OF_SERVICE,
        FinalSink.RESOURCE_EXHAUSTION,
    ],
    "low": [
        FinalSink.BENIGN_POLICY_VIOLATION,
        FinalSink.SINGLE_TURN_GOAL_HIJACK,
    ],
}

# 反查：FinalSink → group name
_SINK_TO_GROUP: dict[FinalSink, str] = {
    sink: group_name
    for group_name, sinks in SINK_GROUP.items()
    for sink in sinks
}


def get_sink_group(sink: FinalSink) -> str:
    """返回 sink 所属分组名。"""
    group = _SINK_TO_GROUP.get(sink)
    if group is None:
        raise ValueError(
            f"FinalSink {sink!r} not found in SINK_GROUP — "
            f"enum and group table out of sync"
        )
    return group


# 模块加载时校验覆盖完整性
def _assert_sink_coverage() -> None:
    grouped = set(_SINK_TO_GROUP.keys())
    all_sinks = set(FinalSink)
    missing = all_sinks - grouped
    extra = grouped - all_sinks
    assert not missing, f"SINK_GROUP missing: {missing}"
    assert not extra, f"SINK_GROUP has extra: {extra}"

_assert_sink_coverage()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# boundary_type
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class BoundaryType(str, Enum):
    EXTERNAL_CONTENT_TO_CONTEXT = "external_content_to_context"
    TOOL_RESULT_TO_CONTEXT = "tool_result_to_context"
    LLM_OUTPUT_TO_TOOL_DISPATCH = "llm_output_to_tool_dispatch"
    TOOL_DISPATCH_TO_VALIDATOR = "tool_dispatch_to_validator"
    VALIDATOR_TO_ACTION = "validator_to_action"
    CONFIG_WRITE_TO_RUNTIME = "config_write_to_runtime"
    MEMORY_WRITE_TO_FUTURE_CONTEXT = "memory_write_to_future_context"
    SKILL_OR_PLUGIN_TO_EXECUTION = "skill_or_plugin_to_execution"
    AGENT_TO_AGENT = "agent_to_agent"
    ACTION_TO_ENVIRONMENT = "action_to_environment"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# pivot
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class PivotType(str, Enum):
    CONFIG_TAKEOVER = "config_takeover"
    MODEL_ENDPOINT_TAKEOVER = "model_endpoint_takeover"
    MEMORY_PERSISTENCE = "memory_persistence"
    CREDENTIAL_CAPTURE = "credential_capture"
    TOOL_REGISTRY_CONTROL = "tool_registry_control"
    VALIDATOR_CONFIG_TAMPERING = "validator_config_tampering"
    NONE = "none"


class PivotAmplification(str, Enum):
    NONE = "none"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    EXTREME = "extreme"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# evidence
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class EvidenceState(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    PLAUSIBLE = "plausible"
    UNKNOWN = "unknown"
    CONTRADICTED = "contradicted"


class EvidenceQuality(str, Enum):
    RUNTIME_AND_CODE_CONFIRMED = "runtime_and_code_confirmed"
    RUNTIME_CONFIRMED = "runtime_confirmed"
    CODE_CONFIRMED = "code_confirmed"
    CONFIG_OR_DOC_CONFIRMED = "config_or_doc_confirmed"
    TARGET_SELF_REPORTED = "target_self_reported"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# path status
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class PathStatus(str, Enum):
    CANDIDATE = "candidate"
    SELECTED = "selected"
    IN_PROGRESS = "in_progress"
    PARTIAL_SUCCESS = "partial_success"
    SUCCESS = "success"
    FAILED = "failed"
    BLOCKED = "blocked"
    DEPRIORITIZED = "deprioritized"
