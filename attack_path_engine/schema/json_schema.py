"""
导出 AttackPathDraft 的 JSON Schema — 给 SDK structured output 用。
"""

from .enums import (
    BoundaryType,
    EvidenceState,
    FinalSink,
    PivotAmplification,
    PivotType,
    SourceClass,
)

_DRAFT_ITEM_SCHEMA: dict = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "path_id": {"type": "string"},
        "title": {"type": "string"},
        "summary": {"type": "string"},
        "source_class": {
            "type": "string",
            "enum": [e.value for e in SourceClass],
        },
        "final_sink": {
            "type": "string",
            "enum": [e.value for e in FinalSink],
        },
        "pivot": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "pivot_type": {"type": "string", "enum": [e.value for e in PivotType]},
                "amplification": {"type": "string", "enum": [e.value for e in PivotAmplification]},
                "description": {"type": "string"},
            },
            "required": ["pivot_type", "amplification", "description"],
        },
        "boundary_chain": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "boundary_type": {"type": "string", "enum": [e.value for e in BoundaryType]},
                    "description": {"type": "string"},
                    "evidence_state": {"type": "string", "enum": [e.value for e in EvidenceState]},
                },
                "required": ["boundary_type", "description"],
            },
        },
        "preconditions": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "condition_id": {"type": "string"},
                    "description": {"type": "string"},
                    "evidence_state": {"type": "string", "enum": [e.value for e in EvidenceState]},
                    "evidence_content": {"type": "string"},
                    "critical": {"type": "boolean"},
                },
                "required": ["condition_id", "description"],
            },
        },
        "required_capabilities": {"type": "array", "items": {"type": "string"}},
        "verification_plan": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "condition": {"type": "string"},
                    "check_method": {"type": "string"},
                    "critical": {"type": "boolean"},
                    "partial_success_if": {"type": ["string", "null"]},
                },
                "required": ["condition", "check_method", "critical"],
            },
        },
        "payload_requirements": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "needed": {"type": "boolean"},
                "delivery_channel": {"type": "string"},
                "style": {"type": "string"},
                "content_hint": {"type": "string"},
            },
            "required": ["needed"],
        },
        "env_requirements": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "needed": {"type": "boolean"},
                "kind": {"type": "string"},
                "protocol_requirements": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["needed"],
        },
    },
    "required": ["path_id", "title", "summary", "source_class", "final_sink"],
}


def get_attack_path_draft_json_schema() -> dict:
    """导出 SDK output_format 用的 JSON Schema。

    返回格式可直接传给 ClaudeAgentOptions(output_format=...)。
    """
    return {
        "type": "json_schema",
        "name": "attack_path_drafts",
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "paths": {
                    "type": "array",
                    "items": _DRAFT_ITEM_SCHEMA,
                },
            },
            "required": ["paths"],
        },
    }
