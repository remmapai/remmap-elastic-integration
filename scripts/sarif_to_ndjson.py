#!/usr/bin/env python3
"""Convert RemMap and NVIDIA SkillSpector SARIF 2.1.0 reports into Elastic ECS NDJSON."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

LEVEL_TO_SEVERITY = {
    "error": ("high", 80),
    "warning": ("medium", 50),
    "note": ("low", 20),
    "none": ("low", 20),
}


def detect_vendor(tool_name: str, info_uri: str) -> str:
    low = f"{tool_name} {info_uri}".lower()
    if "nvidia" in low or "skillspector" in low:
        return "NVIDIA"
    if "remmap" in low:
        return "RemMap"
    return tool_name or "unknown"


def sarif_to_ecs_events(sarif_doc: dict[str, Any], *, timestamp: str | None = None) -> list[dict[str, Any]]:
    now = timestamp or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    events: list[dict[str, Any]] = []
    for run in sarif_doc.get("runs", []):
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {})
        tool_name = str(driver.get("name", "unknown"))
        tool_version = str(driver.get("version", ""))
        info_uri = str(driver.get("informationUri", ""))
        vendor = detect_vendor(tool_name, info_uri)
        run_props = run.get("properties") if isinstance(run.get("properties"), dict) else {}

        rule_meta: dict[str, dict[str, Any]] = {}
        for r in driver.get("rules", []) or []:
            if isinstance(r, dict) and r.get("id"):
                rule_meta[str(r["id"])] = r

        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId", "UNKNOWN"))
            meta = rule_meta.get(rule_id, {})
            level = str(res.get("level") or meta.get("defaultConfiguration", {}).get("level") or "warning").lower()
            vuln_sev, num_sev = LEVEL_TO_SEVERITY.get(level, ("medium", 50))
            msg = str(res.get("message", {}).get("text", ""))
            file_path = ""
            start_line = 0
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation", {})
                file_path = str(phys.get("artifactLocation", {}).get("uri", ""))
                start_line = int(phys.get("region", {}).get("startLine", 0) or 0)

            event: dict[str, Any] = {
                "@timestamp": now,
                "event": {
                    "kind": "alert",
                    "category": ["vulnerability"],
                    "type": ["info"],
                    "module": "remmap_ai_security",
                    "dataset": "remmap_ai_security.sarif_findings",
                    "severity": num_sev,
                },
                "rule": {
                    "id": rule_id,
                    "name": str(meta.get("name") or meta.get("shortDescription", {}).get("text") or rule_id),
                    "ruleset": tool_name,
                    "category": str(meta.get("properties", {}).get("category", "ai-security")),
                },
                "vulnerability": {
                    "severity": vuln_sev,
                    "description": msg,
                    "scanner": {"vendor": vendor},
                },
                "file": {"path": file_path},
                "remmap": {
                    "sarif": {
                        "line": start_line,
                        "tool_version": tool_version,
                    }
                },
            }
            if "score" in run_props:
                event["remmap"]["sarif"]["risk_score"] = run_props["score"]
            if "verdict" in run_props:
                event["remmap"]["sarif"]["verdict"] = run_props["verdict"]
            events.append(event)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert RemMap and NVIDIA SkillSpector SARIF 2.1.0 to Elastic ECS NDJSON.")
    parser.add_argument("sarif_files", nargs="+", help="One or more SARIF 2.1.0 JSON files.")
    parser.add_argument("-o", "--output", default="", help="Output NDJSON path (default: stdout).")
    args = parser.parse_args(argv)

    all_events: list[dict[str, Any]] = []
    for p in args.sarif_files:
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        all_events.extend(sarif_to_ecs_events(doc))

    out_lines = "".join(json.dumps(e, sort_keys=True) + "\n" for e in all_events)
    if args.output:
        Path(args.output).write_text(out_lines, encoding="utf-8")
    else:
        sys.stdout.write(out_lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
