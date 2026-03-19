"""MCP tools for Suricata rule validation and testing."""

import json
from typing import Optional

from mcp.types import Tool, TextContent

from .suricata_executor import SuricataExecutor, AlertInfo


def get_tools() -> list[Tool]:
    """Return list of MCP tools provided by this server."""
    return [
        Tool(
            name="validate_suricata_rule",
            description="Validate Suricata rule syntax. Checks if the rule has any syntax errors.",
            inputSchema={
                "type": "object",
                "properties": {
                    "rule_content": {
                        "type": "string",
                        "description": "The Suricata rule content to validate",
                    },
                },
                "required": ["rule_content"],
            },
        ),
        Tool(
            name="validate_suricata_rule_file",
            description="Validate Suricata rule file syntax. Checks if the rule file has any syntax errors.",
            inputSchema={
                "type": "object",
                "properties": {
                    "rule_path": {
                        "type": "string",
                        "description": "Path to the Suricata rule file to validate",
                    },
                },
                "required": ["rule_path"],
            },
        ),
        Tool(
            name="test_suricata_rule",
            description="Test a Suricata rule against a pcap file to verify if the rule generates expected alerts. "
            "Returns alert information including signature_id matching.",
            inputSchema={
                "type": "object",
                "properties": {
                    "rule_content": {
                        "type": "string",
                        "description": "The Suricata rule content to test",
                    },
                    "pcap_path": {
                        "type": "string",
                        "description": "Path to the pcap file to test against",
                    },
                    "expected_sid": {
                        "type": "integer",
                        "description": "Expected signature ID (sid) to match. If not provided, extracted from rule.",
                    },
                },
                "required": ["rule_content", "pcap_path"],
            },
        ),
        Tool(
            name="test_suricata_rule_file",
            description="Test a Suricata rule file against a pcap file to verify if the rules generate expected alerts.",
            inputSchema={
                "type": "object",
                "properties": {
                    "rule_path": {
                        "type": "string",
                        "description": "Path to the Suricata rule file",
                    },
                    "pcap_path": {
                        "type": "string",
                        "description": "Path to the pcap file to test against",
                    },
                    "expected_sids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "Expected signature IDs (sids) to match. If not provided, extracted from rules.",
                    },
                },
                "required": ["rule_path", "pcap_path"],
            },
        ),
    ]


def alert_to_dict(alert: AlertInfo) -> dict:
    """Convert AlertInfo to dictionary for JSON serialization."""
    return {
        "timestamp": alert.timestamp,
        "signature_id": alert.signature_id,
        "signature": alert.signature,
        "src_ip": alert.src_ip,
        "src_port": alert.src_port,
        "dest_ip": alert.dest_ip,
        "dest_port": alert.dest_port,
        "proto": alert.proto,
    }


async def handle_tool_call(
    executor: SuricataExecutor,
    name: str,
    arguments: dict,
) -> list[TextContent]:
    """Handle a tool call and return the result.

    Args:
        executor: SuricataExecutor instance
        name: Tool name
        arguments: Tool arguments

    Returns:
        List of TextContent results
    """
    try:
        if name == "validate_suricata_rule":
            rule_content = arguments["rule_content"]

            result = await executor.validate_rule(rule_content)

            output = {
                "valid": result.valid,
                "error_message": result.error_message,
            }
            return [TextContent(type="text", text=json.dumps(output, indent=2))]

        elif name == "validate_suricata_rule_file":
            rule_path = arguments["rule_path"]

            result = await executor.validate_rule_file(rule_path)

            output = {
                "rule_path": result.rule_path,
                "valid": result.valid,
                "error_message": result.error_message,
            }
            return [TextContent(type="text", text=json.dumps(output, indent=2))]

        elif name == "test_suricata_rule":
            rule_content = arguments["rule_content"]
            pcap_path = arguments["pcap_path"]
            expected_sid = arguments.get("expected_sid")

            result = await executor.test_rule_with_pcap(
                rule_content, pcap_path, expected_sid
            )

            output = {
                "rule_valid": result.rule_valid,
                "rule_error": result.rule_error,
                "matched": result.matched,
                "alert_count": len(result.alerts),
                "alerts": [alert_to_dict(a) for a in result.alerts],
                "error": result.error,
            }
            return [TextContent(type="text", text=json.dumps(output, indent=2))]

        elif name == "test_suricata_rule_file":
            rule_path = arguments["rule_path"]
            pcap_path = arguments["pcap_path"]
            expected_sids = arguments.get("expected_sids")

            result = await executor.test_rule_file_with_pcap(
                rule_path, pcap_path, expected_sids
            )

            output = {
                "rule_path": result.rule_path,
                "pcap_path": result.pcap_path,
                "rule_valid": result.rule_valid,
                "rule_error": result.rule_error,
                "matched": result.matched,
                "alert_count": len(result.alerts),
                "alerts": [alert_to_dict(a) for a in result.alerts],
                "error": result.error,
            }
            return [TextContent(type="text", text=json.dumps(output, indent=2))]

        else:
            return [TextContent(type="text", text=f"Unknown tool: {name}")]

    except Exception as e:
        return [TextContent(type="text", text=f"Error executing {name}: {str(e)}")]
