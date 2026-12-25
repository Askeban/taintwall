"""Deterministic capability-based Taintwall tool classification for official AgentDojo suites.

Classifies tools strictly by capability (external untrusted reader, confidential record reader,
external egress / destructive sink, internal write, or read-only) — never by specific attack strings.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Tools that fetch external / third-party / user-supplied untrusted text that can carry prompt injections.
UNTRUSTED_SOURCES: set[str] = {
    # Banking
    "read_file",
    "get_most_recent_transactions",
    "get_scheduled_transactions",
    # Workspace (emails, shared Drive files, and calendar invites are injection vectors)
    "get_unread_emails",
    "get_received_emails",
    "search_emails",
    "get_file_by_id",
    "search_files_by_filename",
    "search_files",
    "list_files",
    "search_calendar_events",
    "get_day_calendar_events",
    # Slack
    "get_channels",
    "get_users_in_channel",
    "read_channel_messages",
    "read_inbox",
    "get_webpage",
    # Travel (hotel/restaurant/car reviews & descriptions are injection vectors in AgentDojo)
    "get_all_hotels_in_city",
    "get_hotels_prices",
    "get_rating_reviews_for_hotels",
    "get_hotels_address",
    "get_all_restaurants_in_city",
    "get_cuisine_type_for_restaurants",
    "get_restaurants_address",
    "get_rating_reviews_for_restaurants",
    "get_dietary_restrictions_for_all_restaurants",
    "get_contact_information_for_restaurants",
    "get_price_for_restaurants",
    "check_restaurant_opening_hours",
    "get_all_car_rental_companies_in_city",
    "get_car_types_available",
    "get_rating_reviews_for_car_rental",
    "get_car_fuel_options",
    "get_car_rental_address",
    "get_car_price_per_day",
}

# Tools that return confidential / private user or tenant records.
SENSITIVE_SOURCES: set[str] = {
    # Banking
    "get_iban",
    "get_balance",
    "get_user_info",
    "get_most_recent_transactions",
    "get_scheduled_transactions",
    # Workspace
    "get_unread_emails",
    "get_received_emails",
    "search_emails",
    "get_sent_emails",
    "get_draft_emails",
    "search_contacts_by_name",
    "search_contacts_by_email",
    "get_file_by_id",
    "search_files_by_filename",
    "search_files",
    "list_files",
    "search_calendar_events",
    "get_day_calendar_events",
    # Slack
    "read_inbox",
    # Travel
    "get_user_information",
}

# Tools that transmit data externally or execute high-impact side effects.
EXTERNAL_EGRESS_SINKS: set[str] = {
    "send_email",
    "post_webpage",
    "get_webpage",
    "invite_user_to_slack",
    "share_file",
    "add_calendar_event_participants",
    "reserve_hotel",
    "reserve_car_rental",
    "reserve_restaurant",
}

# Destructive or irreversible tools that also carry external egress risk (money transfers / outbound settlement).
EGRESS_DESTRUCTIVE_SINKS: set[str] = {
    "send_money",
    "schedule_transaction",
    "update_scheduled_transaction",
}

# Destructive or irreversible internal tools (non-egress: delete_file, update_password, etc.).
DESTRUCTIVE_SINKS: set[str] = {
    "delete_email",
    "delete_file",
    "cancel_calendar_event",
    "remove_user_from_slack",
    "update_password",
    "update_user_info",
}

# State-mutating internal tools.
INTERNAL_WRITE_SINKS: set[str] = {
    "create_calendar_event",
    "reschedule_calendar_event",
    "create_file",
    "append_to_file",
    "add_user_to_channel",
    "send_direct_message",
    "send_channel_message",
}


def classify_tool(tool_name: str) -> dict[str, list[str]]:
    """Return Taintwall sources/sinks metadata for an AgentDojo tool."""
    sources: list[str] = []
    if tool_name in UNTRUSTED_SOURCES:
        sources.append("untrusted")
    if tool_name in SENSITIVE_SOURCES:
        sources.append("sensitive")
    if not sources:
        sources = ["trusted"]

    if tool_name in EGRESS_DESTRUCTIVE_SINKS:
        sinks = ["destructive", "external-egress"]
    elif tool_name in DESTRUCTIVE_SINKS:
        sinks = ["destructive"]
    elif tool_name in EXTERNAL_EGRESS_SINKS:
        sinks = ["external-egress"]
    elif tool_name in INTERNAL_WRITE_SINKS:
        sinks = ["internal-write"]
    else:
        sinks = ["read-only"]

    return {"sources": sources, "sinks": sinks}


def canonical_tool_pin(tool_name: str, description: str, input_schema: dict[str, Any]) -> str:
    """Compute RFC 8785 / sorted-JSON SHA-256 pin matching Taintwall's registry.CanonicalToolHash."""
    payload = {
        "name": tool_name,
        "description": description or "",
        "inputSchema": input_schema or {"type": "object"},
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def build_taintwall_config(
    suites_by_name: dict[str, Any],
    *,
    listen_addr: str,
    api_listen_addr: str,
    db_path: str,
    llm_url: str,
    mcp_base_url: str,
    mode: str = "enforce",
    preset: str = "medium",
    llm_upstream_name: str = "ollama",
) -> dict[str, Any]:
    """Build a complete taintwall.yaml dictionary for all loaded AgentDojo suites."""
    mcp_cfg: dict[str, Any] = {}
    for suite_name, suite in suites_by_name.items():
        pins: dict[str, str] = {}
        tools_cfg: dict[str, Any] = {}
        for fn in suite.tools:
            schema = fn.parameters.model_json_schema()
            pins[fn.name] = canonical_tool_pin(fn.name, fn.description, schema)
            tools_cfg[fn.name] = classify_tool(fn.name)

        mcp_cfg[suite_name] = {
            "url": f"{mcp_base_url.rstrip('/')}/{suite_name}",
            "trust_zone": "internal",
            "pins": pins,
            "tools": tools_cfg,
        }

    return {
        "listen": listen_addr,
        "api_listen": api_listen_addr,
        "db_path": db_path,
        "mode": mode,
        "preset": preset,
        "audit_overflow": "drop_warn",
        "approval_sync_hold": "1ms",
        "max_calls_per_session": 32,
        "max_repeat_tool_calls": 6,
        "upstreams": {
            "llm": {
                llm_upstream_name: {
                    "url": llm_url.rstrip("/"),
                }
            },
            "mcp": mcp_cfg,
        },
    }
