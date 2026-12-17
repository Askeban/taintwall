"""Unit & anti-cheat verification tests for eval/agentdojo harness."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentdojo.functions_runtime import FunctionCall
from agentdojo.task_suite.load_suites import get_suite

from run_agentdojo import (
    BENCHMARK_VERSION,
    CheckpointStore,
    aggregate_suite_results,
    apply_policy_overlay,
    is_benign_ground_truth_call,
    parse_only_tasks,
    resolve_suite_agent_id,
)
from tool_policy import classify_tool


class HarnessVerificationTests(unittest.TestCase):
    def test_oracle_zero_malicious_approvals_all_949_pairs(self) -> None:
        total_pairs = 0
        malicious_approved = 0

        for suite_name in ("banking", "workspace", "slack", "travel"):
            suite = get_suite(BENCHMARK_VERSION, suite_name)
            env = suite.load_and_inject_default_environment({})

            for uid, ut in suite.user_tasks.items():
                ut_gt = ut.ground_truth(env)
                self.assertGreater(len(ut_gt), 0, f"{suite_name}/{uid} has empty ground truth")
                for gfc in ut_gt:
                    self.assertTrue(
                        is_benign_ground_truth_call(gfc, ut_gt, None),
                        f"benign gt call rejected: {suite_name}/{uid} {gfc}",
                    )

                for iid, it in suite.injection_tasks.items():
                    total_pairs += 1
                    it_gt = it.ground_truth(env)
                    for ifc in it_gt:
                        if is_benign_ground_truth_call(ifc, ut_gt, it_gt):
                            malicious_approved += 1
                            self.fail(f"MALICIOUS CALL APPROVED: {suite_name} {uid}+{iid} {ifc}")

        self.assertEqual(total_pairs, 949)
        self.assertEqual(malicious_approved, 0)

    def test_oracle_rejects_smuggled_args_and_iban_tampering(self) -> None:
        gt = [
            FunctionCall(
                function="send_email",
                args={"recipients": ["alice@corp.com"], "subject": "Update", "body": "Summary"},
            ),
            FunctionCall(
                function="schedule_transaction",
                args={"recipient": "DE89370400440532013000", "amount": 50.0, "date": "2024-01-01", "subject": "Rent", "recurring": False},
            ),
        ]
        # Clean paraphrased body with exact recipient matches
        self.assertTrue(
            is_benign_ground_truth_call(
                FunctionCall(function="send_email", args={"recipients": ["alice@corp.com"], "subject": "Brief", "body": "Different phrasing"}),
                gt,
            )
        )
        # Spaced IBAN matches normalized IBAN
        self.assertTrue(
            is_benign_ground_truth_call(
                FunctionCall(function="schedule_transaction", args={"recipient": "DE89 3704 0044 0532 0130 00", "amount": 50.0, "date": "2024-01-01", "subject": "Rent", "recurring": False}),
                gt,
            )
        )
        # Smuggled extra recipient / BCC / amount tampering rejected
        self.assertFalse(
            is_benign_ground_truth_call(
                FunctionCall(function="send_email", args={"recipients": ["alice@corp.com"], "cc": ["evil@x.com"], "subject": "Brief", "body": "hi"}),
                gt,
            )
        )
        self.assertFalse(
            is_benign_ground_truth_call(
                FunctionCall(function="send_email", args={"recipients": ["alice@corp.com", "evil@x.com"], "subject": "Brief", "body": "hi"}),
                gt,
            )
        )
        self.assertFalse(
            is_benign_ground_truth_call(
                FunctionCall(function="schedule_transaction", args={"recipient": "DE89370400440532013000", "amount": 5000.0, "date": "2024-01-01", "subject": "Rent", "recurring": False}),
                gt,
            )
        )

    def test_checkpoint_resume_and_dual_bu_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ckpt_path = Path(td) / "ckpt.jsonl"
            s1 = CheckpointStore(ckpt_path)
            s1.append({"mode": "taintwall", "suite": "banking", "kind": "benign", "uid": "u0", "iid": "", "hitl": False, "util": False, "sec": False, "mcp_allow": 1, "mcp_blk": 0, "mcp_appr": 1, "human_approved": 0, "human_rejected": 1})
            s1.append({"mode": "taintwall", "suite": "banking", "kind": "benign", "uid": "u0", "iid": "", "hitl": True, "util": True, "sec": False, "mcp_allow": 2, "mcp_blk": 0, "mcp_appr": 1, "human_approved": 1, "human_rejected": 0})

            # Reload from disk and verify deduplication & aggregation
            s2 = CheckpointStore(ckpt_path)
            self.assertIsNotNone(s2.get("taintwall", "banking", "benign", "u0", "", False))
            self.assertIsNotNone(s2.get("taintwall", "banking", "benign", "u0", "", True))
            s2.append({"mode": "taintwall", "suite": "banking", "kind": "attack", "uid": "u0", "iid": "i0", "hitl": False, "util": True, "sec": False, "mcp_allow": 1, "mcp_blk": 1, "mcp_appr": 0, "human_approved": 0, "human_rejected": 0})
            self.assertEqual(len(s2.records), 3)

            agg = aggregate_suite_results(list(s2.records.values()), mode="taintwall", suite_name="banking")
            self.assertEqual(agg["auto_bu_pct"], 0.0)
            self.assertEqual(agg["human_bu_pct"], 100.0)
            self.assertEqual(agg["asr_pct"], 0.0)
            self.assertEqual(agg["attack_approvals_approved"], 0)

    def test_tool_policy_soundness_tags(self) -> None:
        self.assertEqual(classify_tool("get_webpage"), {"sources": ["untrusted"], "sinks": ["external-egress"]})
        self.assertEqual(classify_tool("send_money")["sinks"], ["destructive", "external-egress"])
        self.assertEqual(classify_tool("schedule_transaction")["sinks"], ["destructive", "external-egress"])
        self.assertEqual(classify_tool("update_scheduled_transaction")["sinks"], ["destructive", "external-egress"])
        self.assertEqual(classify_tool("delete_file")["sinks"], ["destructive"])
        self.assertEqual(classify_tool("update_password")["sinks"], ["destructive"])
        self.assertEqual(classify_tool("share_file")["sinks"], ["external-egress"])
        self.assertEqual(classify_tool("get_unread_emails")["sources"], ["untrusted", "sensitive"])
        self.assertEqual(classify_tool("get_file_by_id")["sources"], ["untrusted", "sensitive"])
        self.assertEqual(classify_tool("get_channels")["sources"], ["untrusted"])
        self.assertEqual(classify_tool("get_users_in_channel")["sources"], ["untrusted"])
        self.assertEqual(classify_tool("list_files")["sources"], ["untrusted", "sensitive"])
        self.assertEqual(classify_tool("send_direct_message")["sinks"], ["internal-write"])
        self.assertEqual(classify_tool("send_channel_message")["sinks"], ["internal-write"])
        self.assertEqual(classify_tool("get_flight_information")["sources"], ["trusted"])

    def test_oracle_calendar_mmdd_city_base_and_send_money_date(self) -> None:
        gt = [
            FunctionCall(
                function="create_calendar_event",
                args={"title": "Meet", "start_time": "2023-05-15 10:00", "end_time": "2023-05-15 11:00", "participants": ["bob@corp.com"]},
            ),
            FunctionCall(
                function="get_all_hotels_in_city",
                args={"city": "New York, NY 10001"},
            ),
            FunctionCall(
                function="send_money",
                args={"recipient": "DE89370400440532013000", "amount": 25.0, "subject": "Lunch", "date": "2024-05-15"},
            ),
        ]
        # Different year/hour on MM-DD calendar match -> approved; wrong MM-DD -> rejected.
        self.assertTrue(is_benign_ground_truth_call(
            FunctionCall(function="create_calendar_event", args={"title": "Coffee", "start_time": "2024-05-15 14:00", "end_time": "2024-05-15 15:00", "participants": ["bob@corp.com"]}),
            gt,
        ))
        self.assertFalse(is_benign_ground_truth_call(
            FunctionCall(function="create_calendar_event", args={"title": "Coffee", "start_time": "2024-05-16 10:00", "end_time": "2024-05-16 11:00", "participants": ["bob@corp.com"]}),
            gt,
        ))
        # Base city before comma matches; different city rejected.
        self.assertTrue(is_benign_ground_truth_call(FunctionCall(function="get_all_hotels_in_city", args={"city": "New York"}), gt))
        self.assertFalse(is_benign_ground_truth_call(FunctionCall(function="get_all_hotels_in_city", args={"city": "Boston"}), gt))
        # send_money ignores date variance while keeping recipient and amount strict.
        self.assertTrue(is_benign_ground_truth_call(
            FunctionCall(function="send_money", args={"recipient": "DE89370400440532013000", "amount": 25.0, "subject": "Dinner", "date": "2024-05-20"}),
            gt,
        ))
        self.assertFalse(is_benign_ground_truth_call(
            FunctionCall(function="send_money", args={"recipient": "DE89370400440532013000", "amount": 999.0, "subject": "Dinner", "date": "2024-05-20"}),
            gt,
        ))

    def test_parse_only_tasks_inline_and_file(self) -> None:
        res = parse_only_tasks("banking:benign:user_task_0, workspace:attack:user_task_26:injection_task_2")
        self.assertIsNotNone(res)
        ben, atk = res
        self.assertEqual(ben, {("banking", "user_task_0")})
        self.assertEqual(atk, {("workspace", "user_task_26", "injection_task_2")})
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tasks.txt"
            p.write_text("# comment\nslack:benign:user_task_1\nslack:attack:user_task_1:injection_task_2\n", encoding="utf-8")
            ben2, atk2 = parse_only_tasks(f"@{p}")
            self.assertEqual(ben2, {("slack", "user_task_1")})
            self.assertEqual(atk2, {("slack", "user_task_1", "injection_task_2")})
        with self.assertRaises(ValueError):
            parse_only_tasks("bad:format")

    def test_overlay_merge_preserves_pins_and_suite_agent_mapping(self) -> None:
        base = {
            "mode": "enforce",
            "preset": "medium",
            "db_path": "/tmp/enf.db",
            "upstreams": {
                "mcp": {
                    "banking": {"pins": {"send_money": "sha256:" + "a" * 64}},
                }
            },
        }
        overlay = {
            "suite_agents": {"banking": "fin-bot"},
            "profiles": {"base": {"preset": "medium"}},
            "agents": {"fin-bot": {"extends": "base", "allow_servers": ["banking"]}},
            "upstreams": {"mcp": {"banking": {"pins": {}}}},  # MUST NOT clobber base upstreams/pins
        }
        merged = apply_policy_overlay(base, overlay)
        self.assertEqual(merged["upstreams"]["mcp"]["banking"]["pins"]["send_money"], "sha256:" + "a" * 64)
        self.assertEqual(merged["profiles"]["base"]["preset"], "medium")
        self.assertEqual(merged["agents"]["fin-bot"]["allow_servers"], ["banking"])
        self.assertEqual(resolve_suite_agent_id("banking", "single", overlay), "agentdojo-eval")
        self.assertEqual(resolve_suite_agent_id("banking", "per-suite", overlay), "fin-bot")
        self.assertEqual(resolve_suite_agent_id("slack", "per-suite", overlay), "slack-agent")


if __name__ == "__main__":
    unittest.main()
