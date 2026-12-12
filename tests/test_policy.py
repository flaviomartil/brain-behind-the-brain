"""Tests for capability policy, canonical path containment, attenuation, and HMAC tokens."""

import os
import tempfile
import unittest
from pathlib import Path

from brain_behind_the_brain.policy import (
    ActionIntent,
    CapabilityPolicy,
    CapabilityToken,
    PolicyMode,
    PrivilegeLevel,
    check_path_containment,
    evaluate_policy,
    sha256_bytes,
)


class TestPolicyAndContainment(unittest.TestCase):
    def test_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            res = check_path_containment(ws, "../outside.txt")
            self.assertFalse(res.allowed)
            self.assertEqual(res.reason_code, "PATH_TRAVERSAL")

    def test_symlink_escape_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            outside = Path(tmp) / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            link = ws / "escape.txt"
            try:
                os.symlink(outside, link)
                res = check_path_containment(ws, "escape.txt")
            except OSError:
                # Simulate symlink resolution when host lacks SeCreateSymbolicLinkPrivilege
                from unittest.mock import patch

                link.write_text("placeholder", encoding="utf-8")
                orig_realpath = os.path.realpath

                def fake_realpath(p: str | os.PathLike[str]) -> str:
                    if str(p).endswith("escape.txt"):
                        return orig_realpath(outside)
                    return orig_realpath(p)

                with patch.object(Path, "is_symlink", autospec=True, side_effect=lambda self: self.name == "escape.txt"):
                    with patch("brain_behind_the_brain.policy.os.path.realpath", side_effect=fake_realpath):
                        res = check_path_containment(ws, "escape.txt")

            self.assertFalse(res.allowed)
            self.assertEqual(res.reason_code, "SYMLINK_ESCAPE")
            self.assertTrue(res.symlink_detected)

    def test_nonexistent_leaf_inside_workspace_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            (ws / "notes").mkdir(parents=True)
            res = check_path_containment(ws, "notes/new_file.json")
            self.assertTrue(res.allowed)
            self.assertEqual(res.relative_path, "notes/new_file.json")

    def test_monotonic_attenuation_blocks_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = CapabilityPolicy.default_for_workspace(tmp, mode=PolicyMode.READ_ONLY)
            with self.assertRaises(ValueError):
                parent.attenuate(child_mode=PolicyMode.SCOPED_WRITE)
            with self.assertRaises(ValueError):
                parent.attenuate(child_max_privilege=PrivilegeLevel.WRITE)

            child = parent.attenuate(allowed_actions={"read_file"})
            self.assertEqual([r.action for r in child.rules], ["read_file"])

    def test_confused_deputy_self_delegation_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol = CapabilityPolicy.default_for_workspace(tmp, mode=PolicyMode.SCOPED_WRITE)
            intent = ActionIntent(
                intent_id="i1",
                actor="worker-a",
                delegator="worker-a",
                action="read_file",
                target="notes/a.md",
            )
            dec = evaluate_policy(pol, intent)
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason_code, "CONFUSED_DEPUTY_SELF_DELEGATION")

    def test_param_allowlist_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol = CapabilityPolicy.default_for_workspace(tmp, mode=PolicyMode.SCOPED_WRITE)
            intent = ActionIntent(
                intent_id="i2",
                actor="worker-a",
                action="read_file",
                target="notes/a.md",
                params={"shell_inject": "rm -rf /"},
            )
            dec = evaluate_policy(pol, intent)
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason_code, "PARAM_NOT_ALLOWLISTED")

    def test_capability_token_rejects_mutation_and_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol = CapabilityPolicy.default_for_workspace(tmp, mode=PolicyMode.SCOPED_WRITE)
            payload = b'{"ok": true}'
            intent = ActionIntent(
                intent_id="i3",
                actor="worker-a",
                action="patch_file",
                target="notes/config.json",
                payload_sha256=sha256_bytes(payload),
            )
            dec = evaluate_policy(pol, intent)
            secret = b"secret-key"
            tok = CapabilityToken.issue(
                token_id="tok-1",
                intent=intent,
                canonical_target=dec.canonical_target,
                policy_digest=pol.policy_digest(),
                approver="human",
                secret_key=secret,
                ttl_seconds=60,
                now=1000.0,
            )
            ok, code, _ = tok.verify(
                intent=intent,
                canonical_target=dec.canonical_target,
                payload_bytes=b'{"ok": false}',
                policy_digest=pol.policy_digest(),
                secret_key=secret,
                now=1010.0,
            )
            self.assertFalse(ok)
            self.assertEqual(code, "PAYLOAD_DIGEST_MISMATCH")

            ok2, code2, _ = tok.verify(
                intent=intent,
                canonical_target=dec.canonical_target,
                payload_bytes=payload,
                policy_digest=pol.policy_digest(),
                secret_key=secret,
                now=1100.0,
            )
            self.assertFalse(ok2)
            self.assertEqual(code2, "TOKEN_EXPIRED")


if __name__ == "__main__":
    unittest.main()
