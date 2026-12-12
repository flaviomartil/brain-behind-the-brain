"""Reusable helper script to run BrainWatch Bouncer checks from any skill host."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from brain_behind_the_brain.engine import BrainWatchEngine
from brain_behind_the_brain.policy import ActionIntent, CapabilityPolicy, PolicyMode
from brain_behind_the_brain.storage import AuditStore


def check_intent(workspace: str, actor: str, action: str, target: str, params: dict | None = None) -> dict:
    policy = CapabilityPolicy.default_for_workspace(workspace, mode=PolicyMode.SCOPED_WRITE)
    store = AuditStore(":memory:")
    try:
        engine = BrainWatchEngine(policy, store)
        decision = engine.check(
            ActionIntent(
                intent_id="skill-helper",
                actor=actor,
                action=action,
                target=target,
                params=params or {},
            )
        )
        return decision.to_dict()
    finally:
        store.close()


if __name__ == "__main__":
    ws = sys.argv[1] if len(sys.argv) > 1 else "."
    act = sys.argv[2] if len(sys.argv) > 2 else "read_file"
    tgt = sys.argv[3] if len(sys.argv) > 3 else "notes/config.json"
    print(json.dumps(check_intent(ws, "skill-agent", act, tgt), indent=2))
