"""Tests for BrainWatchEngine: Bouncer, digest-bound execute, reconcile, circuit breaker, and demo."""

import tempfile
import unittest
from pathlib import Path

from brain_behind_the_brain.engine import BrainWatchEngine, run_demo_scenario
from brain_behind_the_brain.policy import ActionIntent, CapabilityPolicy, PolicyMode, sha256_bytes
from brain_behind_the_brain.storage import AuditStore


class TestEngine(unittest.TestCase):
    def test_reconcile_mismatch_trips_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "notes").mkdir()
            target = ws / "notes" / "config.json"
            target.write_text('{"a": 1}', encoding="utf-8")

            pol = CapabilityPolicy.default_for_workspace(ws, mode=PolicyMode.SCOPED_WRITE)
            store = AuditStore(":memory:")
            engine = BrainWatchEngine(pol, store, seed=7, fixed_clock=100.0)

            expected_payload = b'{"a": 2}'
            intent = ActionIntent(
                intent_id="i-rec",
                actor="agent-1",
                action="patch_file",
                target="notes/config.json",
                payload_sha256=sha256_bytes(expected_payload),
                expected_postcondition={
                    "target_exists": True,
                    "expected_sha256": sha256_bytes(expected_payload),
                    "allowed_side_effects": [],
                },
            )
            # File still has {"a": 1}, so reconcile must fail and trip breaker
            rec = engine.reconcile(intent, actual_target_path=target)
            self.assertFalse(rec.verified)
            self.assertEqual(rec.reason_code, "POSTCONDITION_MISMATCH")
            self.assertEqual(rec.breaker_status, "TRIPPED")

            # Subsequent check must be denied because breaker is TRIPPED
            dec = engine.check(
                ActionIntent(intent_id="i-after", actor="agent-1", action="read_file", target="notes/config.json")
            )
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason_code, "BREAKER_TRIPPED")
            store.close()

    def test_self_approval_raises_confused_deputy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol = CapabilityPolicy.default_for_workspace(tmp, mode=PolicyMode.SCOPED_WRITE)
            store = AuditStore(":memory:")
            engine = BrainWatchEngine(pol, store)
            intent = ActionIntent(
                intent_id="i-self",
                actor="codex-worker",
                action="patch_file",
                target="notes/config.json",
                payload_sha256=sha256_bytes(b"abc"),
            )
            with self.assertRaises(PermissionError):
                engine.approve(intent, approver="codex-worker")
            store.close()

    def test_demo_scenario_deterministic_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "demo_run"
            d1 = run_demo_scenario(workspace_dir=ws_dir, seed=42)
            d2 = run_demo_scenario(workspace_dir=ws_dir, seed=42)
            self.assertTrue(d1.chain_verified)
            self.assertEqual(d1.event_count, 6)
            self.assertEqual(d1.summary["blocked_attempts"], 2)
            self.assertEqual(d1.summary["verified_actions"], 3)
            self.assertEqual(d1.summary["capabilities_issued"], 1)
            self.assertEqual(
                [e.event_hash for e in d1.events],
                [e.event_hash for e in d2.events],
            )


if __name__ == "__main__":
    unittest.main()
