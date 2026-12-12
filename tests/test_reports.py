"""Tests for multi-format dossier rendering."""

import json
import unittest

from brain_behind_the_brain.engine import run_demo_scenario
from brain_behind_the_brain.reports import render_dossier


class TestReports(unittest.TestCase):
    def test_all_formats_render_cleanly(self) -> None:
        dossier = run_demo_scenario(seed=42)

        txt = render_dossier(dossier, "text", no_color=True)
        self.assertNotIn("\033[", txt)
        self.assertIn("HashChain : VERIFIED", txt)

        js = json.loads(render_dossier(dossier, "json"))
        self.assertEqual(js["event_count"], 6)

        jld = json.loads(render_dossier(dossier, "jsonld"))
        self.assertEqual(jld["@type"], "bw:TrustBoundaryAuditDossier")
        self.assertIn("@context", jld)

        md = render_dossier(dossier, "markdown")
        self.assertIn("## Event Timeline", md)

        html_out = render_dossier(dossier, "html")
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertIn("Trust-Boundary Audit Dossier", html_out)
        self.assertIn("PAYLOAD_DIGEST_MISMATCH", html_out)


if __name__ == "__main__":
    unittest.main()
