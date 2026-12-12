"""Tests for SQLite WAL AuditStore, hash-chain tamper detection, and JSON-LD export."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from brain_behind_the_brain.storage import AuditStore


class TestStorage(unittest.TestCase):
    def test_wal_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            store = AuditStore(db_path)
            store.append_event(
                event_id="e1",
                event_type="CHECK",
                actor="agent",
                action="read_file",
                target="notes/a.md",
                verdict="ALLOW",
                reason_code="ALLOW",
                reason="ok",
                timestamp=100.0,
            )
            store.append_event(
                event_id="e2",
                event_type="EXECUTE",
                actor="agent",
                action="patch_file",
                target="notes/a.md",
                verdict="SUCCESS",
                reason_code="EXEC_VERIFIED",
                reason="ok",
                timestamp=101.0,
            )
            ok, count, broken = store.verify_chain()
            self.assertTrue(ok)
            self.assertEqual(count, 2)
            self.assertIsNone(broken)

            jsonld = store.export_jsonld()
            self.assertEqual(jsonld["@type"], "bw:AuditTrail")
            self.assertTrue(jsonld["bw:chainVerified"])
            self.assertEqual(len(jsonld["events"]), 2)
            store.close()

            # Tamper directly with SQLite row 1
            conn = sqlite3.connect(db_path)
            conn.execute("UPDATE audit_events SET verdict = 'DENY' WHERE seq = 1;")
            conn.commit()
            conn.close()

            store2 = AuditStore(db_path)
            ok2, count2, broken2 = store2.verify_chain()
            self.assertFalse(ok2)
            self.assertEqual(count2, 2)
            self.assertEqual(broken2, 1)
            store2.close()


if __name__ == "__main__":
    unittest.main()
