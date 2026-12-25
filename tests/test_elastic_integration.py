"""Schema, pipeline, ECS mapping, and packaging tests for remmap-elastic-integration."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_package import build_zip  # noqa: E402
from sarif_to_ndjson import sarif_to_ecs_events  # noqa: E402


class TestElasticIntegration(unittest.TestCase):
    def test_manifest_fields_present(self) -> None:
        manifest = (ROOT / "package/manifest.yml").read_text(encoding="utf-8")
        for req in [
            "format_version: 3.0.3",
            "name: remmap_ai_security",
            "version: 0.1.0",
            "email: contact@remmap.com",
            "https://remmap.com/threats.json",
            "threat_feed",
            "sarif_findings",
        ]:
            self.assertIn(req, manifest)

    def test_ingest_pipelines_and_fields_present(self) -> None:
        for ds in ("threat_feed", "sarif_findings"):
            p_dir = ROOT / "package/data_stream" / ds
            self.assertTrue((p_dir / "manifest.yml").is_file())
            self.assertTrue((p_dir / "fields/fields.yml").is_file())
            pipeline = (p_dir / "elasticsearch/ingest_pipeline/default.yml").read_text(encoding="utf-8")
            self.assertIn("processors:", pipeline)
            self.assertIn("on_failure:", pipeline)

    def test_kibana_dashboard_valid_json(self) -> None:
        dash = json.loads((ROOT / "package/kibana/dashboard/remmap-ai-security-overview.json").read_text(encoding="utf-8"))
        self.assertEqual(dash["type"], "dashboard")
        panels = json.loads(dash["attributes"]["panelsJSON"])
        self.assertGreaterEqual(len(panels), 3)

    def test_remmap_and_nvidia_skillspector_sarif_side_by_side(self) -> None:
        remmap_doc = json.loads((ROOT / "tests/fixtures/remmap-skill-scan.sarif.json").read_text(encoding="utf-8"))
        nvidia_doc = json.loads((ROOT / "tests/fixtures/nvidia-skillspector.sarif.json").read_text(encoding="utf-8"))

        ev_remmap = sarif_to_ecs_events(remmap_doc, timestamp="2026-12-25T00:00:00Z")
        ev_nvidia = sarif_to_ecs_events(nvidia_doc, timestamp="2026-12-25T00:00:00Z")

        self.assertEqual(len(ev_remmap), 1)
        self.assertEqual(len(ev_nvidia), 1)

        r0 = ev_remmap[0]
        self.assertEqual(r0["vulnerability"]["scanner"]["vendor"], "RemMap")
        self.assertEqual(r0["rule"]["id"], "SKL004")
        self.assertEqual(r0["rule"]["ruleset"], "remmap-skill-scan")
        self.assertEqual(r0["vulnerability"]["severity"], "high")
        self.assertEqual(r0["event"]["severity"], 80)
        self.assertEqual(r0["remmap"]["sarif"]["risk_score"], 75)
        self.assertEqual(r0["remmap"]["sarif"]["verdict"], "caution")

        n0 = ev_nvidia[0]
        self.assertEqual(n0["vulnerability"]["scanner"]["vendor"], "NVIDIA")
        self.assertEqual(n0["rule"]["id"], "SS-EXFIL-001")
        self.assertEqual(n0["rule"]["ruleset"], "SkillSpector")
        self.assertEqual(n0["vulnerability"]["severity"], "high")
        self.assertEqual(n0["file"]["path"], "skills/untrusted/SKILL.md")

    def test_build_zip_package_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = build_zip(Path(td))
            self.assertTrue(out.is_file())
            with zipfile.ZipFile(out, "r") as zf:
                names = zf.namelist()
                self.assertIn("remmap_ai_security-0.1.0/manifest.yml", names)
                self.assertIn("remmap_ai_security-0.1.0/kibana/dashboard/remmap-ai-security-overview.json", names)
                for n in names:
                    self.assertFalse(any(part.startswith(".") for part in n.split("/")), f"Hidden file in zip: {n}")


if __name__ == "__main__":
    unittest.main()
