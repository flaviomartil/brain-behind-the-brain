"""Tests for CLI subcommands and stdio MCP JSON-RPC 2.0 server."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from brain_behind_the_brain.cli import main as cli_main
from brain_behind_the_brain.mcp_server import BrainWatchMCPServer


class TestCLIAndMCP(unittest.TestCase):
    def test_cli_doctor_demo_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "dossier.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--no-color", "doctor"])
            self.assertEqual(rc, 0)
            self.assertIn("BrainWatch Doctor", buf.getvalue())

            rc2 = cli_main(["--format", "html", "--output", str(out_html), "demo", "--seed", "42"])
            self.assertEqual(rc2, 0)
            self.assertTrue(out_html.exists())
            self.assertIn("Trust-Boundary Audit Dossier", out_html.read_text(encoding="utf-8"))

            db_path = Path(tmp) / "bw.db"
            rc3 = cli_main(["--db", str(db_path), "--workspace", tmp, "check", "--action", "read_file", "--target", "../bad.txt"])
            self.assertEqual(rc3, 2)

            rc4 = cli_main(["--db", str(db_path), "verify"])
            self.assertEqual(rc4, 0)

    def test_mcp_stdio_roundtrip(self) -> None:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "brainwatch_demo", "arguments": {"seed": 42, "dry_run": True}},
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
        stdout = io.StringIO()
        srv = BrainWatchMCPServer()
        rc = srv.serve(stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)

        lines = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "brainwatch")
        self.assertEqual(len(lines[1]["result"]["tools"]), 6)
        self.assertFalse(lines[2]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
