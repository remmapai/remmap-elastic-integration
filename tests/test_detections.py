"""Validation tests for RemMap Kibana detection rules and the Zeek AI security dashboard."""

from __future__ import annotations

import json
import re
try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.10: minimal parser for the TOML subset emitted by generate_detections.py
    tomllib = None
import unittest
import uuid
from pathlib import Path

def _parse_toml_subset(text: str) -> dict:
    """Parse tables, arrays of tables, and JSON-compatible strings, arrays, integers, and booleans."""
    root: dict = {}
    current = root

    def place(container: dict, keys: list, value, array_leaf: bool = False) -> dict:
        for k in keys[:-1]:
            nxt = container.setdefault(k, {})
            if isinstance(nxt, list):
                nxt = nxt[-1]
            container = nxt
        leaf = keys[-1]
        if array_leaf:
            container.setdefault(leaf, []).append({} if value is None else value)
            return container[leaf][-1]
        container[leaf] = value
        return container[leaf]

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            current = place(root, line[2:-2].split("."), None, array_leaf=True)
            continue
        if line.startswith("[") and line.endswith("]"):
            current = place(root, line[1:-1].split("."), {})
            continue
        key, _, val = line.partition("=")
        current[key.strip()] = json.loads(val.strip())
    return root


def load_toml(path: Path) -> dict:
    if tomllib is not None:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    return _parse_toml_subset(path.read_text(encoding="utf-8"))


ROOT = Path(__file__).resolve().parent.parent
RULES_NDJSON = ROOT / "detection-rules" / "remmap-detection-rules.ndjson"
SRC_DIR = ROOT / "detection-rules" / "src"
DASHBOARD_NDJSON = ROOT / "dashboards" / "remmap-zeek-ai-security-dashboard.ndjson"

SEVERITY_RISK = {"low": (1, 21), "medium": (22, 47), "high": (48, 73), "critical": (74, 100)}
NOTICE_NAMES = {
    "RemMap::MCP_Launch_Credentials",
    "RemMap::MCP_Remote_Browser_Control",
    "RemMap::MCP_Lethal_Trifecta",
    "RemMap::A2A_Email_Agent_Risk",
    "RemMap::A2A_Unverified_Agent_Identity",
    "RemMap::A2A_Review_Subagent_Privileges",
    "RemMap::MCP_Risky_Tool_Invocation",
    "RemMap::MCP_Unencrypted_HTTP",
    "RemMap::MCP_External_Endpoint",
    "RemMap::A2A_External_Discovery",
    "RemMap::A2A_Unencrypted_Task",
    "RemMap::Shadow_AI_Burst_Egress",
    "RemMap::DNS_High_Entropy_Label",
    "RemMap::DNS_TXT_Tunnel_Burst",
    "RemMap::DNS_Subdomain_Cardinality_Spike",
    "RemMap::DNS_Unauthorized_DoH",
    "RemMap::Net_Telnet_Management",
    "RemMap::Net_Plaintext_SNMP",
    "RemMap::Net_Unexpected_BGP_Peer",
    "RemMap::Cloud_IMDSv1_Credential_Access",
    "RemMap::Cred_Plaintext_API_Key_HTTP",
    "RemMap::AOF_Tool_Family_Burst",
    "RemMap::AOF_AI_Platform_Exploit_Probe",
    "RemMap::AOF_Framework_Artifact",
}
BANNED_PUBLIC_TERMS = re.compile(r"\b(lane[ -]?[12]|chief of staff|grokbuilds|badlands|internal phase)\b", re.IGNORECASE)


def read_ndjson(path: Path) -> list[dict]:
    objs = []
    raw = path.read_text(encoding="utf-8")
    if not raw.endswith("\n"):
        raise AssertionError(f"{path.name} must end with a newline")
    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            raise AssertionError(f"{path.name}:{n} blank line is not valid NDJSON")
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise AssertionError(f"{path.name}:{n} is not a JSON object")
        objs.append(obj)
    return objs


def balanced(query: str) -> bool:
    depth = 0
    in_str = False
    esc = False
    for ch in query:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_str


def check_kql(query: str) -> None:
    if not balanced(query):
        raise AssertionError(f"unbalanced KQL: {query}")
    if re.search(r"\b(and|or)\s*$", query.strip()) or re.search(r"^\s*(and|or)\b", query.strip()):
        raise AssertionError(f"dangling boolean operator: {query}")
    if re.search(r"\b(and|or)\s+(and|or)\b", query):
        raise AssertionError(f"repeated boolean operator: {query}")


class TestDetectionRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.objects = read_ndjson(RULES_NDJSON)
        cls.rules = [o for o in cls.objects if "rule_id" in o]
        cls.summary = cls.objects[-1]

    def test_rule_count_and_export_summary(self) -> None:
        self.assertGreaterEqual(len(self.rules), 10)
        self.assertLessEqual(len(self.rules), 131)
        self.assertEqual(len(self.objects), len(self.rules) + 1)
        self.assertEqual(self.summary.get("exported_rules_count"), len(self.rules))
        self.assertEqual(self.summary.get("missing_rules_count"), 0)

    def test_required_fields_and_values(self) -> None:
        for rule in self.rules:
            for key in ("rule_id", "name", "description", "query", "risk_score", "severity", "threat", "type", "language", "false_positives"):
                self.assertIn(key, rule, f"{rule.get('name')} missing {key}")
            uuid.UUID(rule["rule_id"])
            self.assertTrue(rule["name"].startswith("RemMap "))
            self.assertIn(rule["severity"], SEVERITY_RISK)
            lo, hi = SEVERITY_RISK[rule["severity"]]
            self.assertIsInstance(rule["risk_score"], int)
            self.assertTrue(lo <= rule["risk_score"] <= hi, f"{rule['name']} risk {rule['risk_score']} outside {rule['severity']} range")
            self.assertIn(rule["type"], ("query", "eql"))
            if rule["type"] == "query":
                self.assertIn(rule["language"], ("kuery", "lucene"))
                check_kql(rule["query"])
            else:
                self.assertEqual(rule["language"], "eql")
                self.assertRegex(rule["query"], r"^(any|sequence|sample)\b.*\bwhere\b")
                self.assertTrue(balanced(rule["query"]))
            self.assertTrue(rule["false_positives"], f"{rule['name']} has no false-positive notes")
            self.assertTrue(rule["index"])
            self.assertIsInstance(rule.get("enabled"), bool)

    def test_mitre_attack_metadata(self) -> None:
        for rule in self.rules:
            if rule["name"] == "RemMap Agent Security: vLLM Starts with Automatic Prefix Caching Disabled":
                self.assertEqual(rule["threat"], [])
                self.assertEqual(rule["severity"], "low")
                self.assertIn("optimization", rule["description"].lower())
            else:
                self.assertTrue(rule["threat"], f"{rule['name']} has no MITRE mapping")
            for th in rule["threat"]:
                self.assertEqual(th["framework"], "MITRE ATT&CK")
                self.assertRegex(th["tactic"]["id"], r"^TA\d{4}$")
                self.assertTrue(th["tactic"]["name"])
                self.assertTrue(th["tactic"]["reference"].startswith("https://attack.mitre.org/tactics/"))
                self.assertTrue(th["technique"], f"{rule['name']} tactic without technique")
                for tech in th["technique"]:
                    self.assertRegex(tech["id"], r"^T\d{4}$")
                    self.assertIsInstance(tech.get("subtechnique", []), list)
                    for sub in tech.get("subtechnique", []):
                        self.assertRegex(sub["id"], r"^T\d{4}\.\d{3}$")
                        self.assertTrue(sub["id"].startswith(tech["id"] + "."))

    def test_unique_rule_ids_and_names(self) -> None:
        ids = [r["rule_id"] for r in self.rules]
        names = [r["name"] for r in self.rules]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule_id")
        self.assertEqual(len(names), len(set(names)), "duplicate rule name")

    def test_every_zeek_notice_is_covered(self) -> None:
        blob = " ".join(r["query"] for r in self.rules)
        for notice in sorted(NOTICE_NAMES):
            self.assertIn(notice, blob, f"no detection rule covers {notice}")
        self.assertIn("aws.cloudtrail", blob)
        self.assertIn("cluster-admin", blob)

    def test_source_files_match_ndjson(self) -> None:
        tomls = sorted(SRC_DIR.glob("*.toml"))
        jsons = sorted(SRC_DIR.glob("*.json"))
        self.assertEqual(len(tomls), len(self.rules))
        self.assertEqual(len(jsons), len(self.rules))
        by_id = {r["rule_id"]: r for r in self.rules}
        for tf in tomls:
            doc = load_toml(tf)
            rule = doc["rule"]
            self.assertIn(rule["rule_id"], by_id)
            ref = by_id[rule["rule_id"]]
            for key in ("name", "query", "risk_score", "severity", "type", "language", "description"):
                self.assertEqual(rule[key], ref[key], f"{tf.name} {key} differs from NDJSON")
            self.assertEqual(len(rule["threat"]), len(ref["threat"]))
            for th in rule["threat"]:
                for tech in th.get("technique", []):
                    if "subtechnique" in tech:
                        self.assertIsInstance(tech["subtechnique"], list)
            jf = tf.with_suffix(".json")
            self.assertTrue(jf.is_file())
            self.assertEqual(json.loads(jf.read_text(encoding="utf-8")), ref, f"{jf.name} differs from NDJSON")


class TestDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.objects = read_ndjson(DASHBOARD_NDJSON)
        cls.saved = [o for o in cls.objects if "type" in o]
        cls.summary = cls.objects[-1]

    def test_structure(self) -> None:
        self.assertEqual(self.summary.get("exportedCount"), len(self.saved))
        self.assertEqual(self.summary.get("missingRefCount"), 0)
        keys = [(o["type"], o["id"]) for o in self.saved]
        self.assertEqual(len(keys), len(set(keys)), "duplicate saved object")
        dashboards = [o for o in self.saved if o["type"] == "dashboard"]
        self.assertEqual(len(dashboards), 1)
        self.assertEqual(dashboards[0]["id"], "remmap-zeek-ai-security-dashboard")

    def test_references_resolve(self) -> None:
        known = {(o["type"], o["id"]) for o in self.saved}
        for o in self.saved:
            for ref in o.get("references", []):
                self.assertIn((ref["type"], ref["id"]), known, f"{o['id']} references missing {ref}")

    def test_panels_and_coverage(self) -> None:
        dash = next(o for o in self.saved if o["type"] == "dashboard")
        panels = json.loads(dash["attributes"]["panelsJSON"])
        json.loads(dash["attributes"]["optionsJSON"])
        self.assertGreaterEqual(len(panels), 4)
        ref_names = {r["name"] for r in dash["references"]}
        for p in panels:
            self.assertIn(p["panelRefName"], ref_names)
            for k in ("x", "y", "w", "h", "i"):
                self.assertIn(k, p["gridData"])
        searches = [o for o in self.saved if o["type"] == "search"]
        self.assertEqual(len(searches), len(panels))
        queries = []
        for s in searches:
            src = json.loads(s["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
            self.assertEqual(src["query"]["language"], "kuery")
            check_kql(src["query"]["query"])
            queries.append(src["query"]["query"])
        blob = " ".join(queries)
        for notice in sorted(NOTICE_NAMES):
            self.assertIn(notice, blob, f"dashboard does not cover {notice}")
        for needle in ("protocol:", "provider:", "aws.cloudtrail", "kubernetes.audit", "OSPF"):
            self.assertIn(needle, blob)


class TestArtexUserAgent(unittest.TestCase):
    def test_user_agent_detection(self):
        import fnmatch

        rule = json.loads((SRC_DIR / "aof_artex_http_user_agent.json").read_text(encoding="utf-8"))
        self.assertEqual(rule["severity"], "high")
        self.assertEqual(rule["language"], "eql")
        self.assertEqual(rule["type"], "eql")
        self.assertEqual(rule["references"], ["https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/", "https://www.fortiguard.com/outbreak-alert/artex", "https://stopartex.com"])
        clause_re = r"([\w.]+) like~ \(([^)]*)\)"
        clauses = re.findall(clause_re, rule["query"])
        self.assertEqual([c[0] for c in clauses], ["user_agent.original", "user_agent"])
        rebuilt = "any where " + " or ".join(f"{field} like~ ({values})" for field, values in clauses)
        self.assertEqual(rule["query"], rebuilt)

        def matches(event):
            for field, values in clauses:
                for pattern in json.loads("[" + values + "]"):
                    if field in event and fnmatch.fnmatchcase(event[field].lower(), pattern.lower()):
                        return True
            return False

        for field in ("user_agent.original", "user_agent"):
            for value in ["artex-enrich/1.0", "ARTEX-ENRICH/1.0", "Mozilla/5.0 (compatible; ARTEX-ENRICH/1.0)", "artex-agent", "ARTEX-AGENT", "Mozilla/5.0 (compatible; ARTEX-AGENT)", "artex/1.0", "ARTEX/1.0", "Mozilla/5.0 (compatible; ARTEX/1.0)", "artx/1.0", "ARTX/1.0", "Mozilla/5.0 (compatible; ARTX/1.0)", "antifox", "ANTIFOX", "Mozilla/5.0 (compatible; ANTIFOX)", "scopeweaver", "SCOPEWEAVER", "Mozilla/5.0 (compatible; SCOPEWEAVER)", "AntiFox/1.0", "ANTIFOX/1.0", "Mozilla/5.0 (compatible; aNTIfOX/1.0)", "ScopeWeaver/2.0", "SCOPEWEAVER/2.0", "Mozilla/5.0 (compatible; sCOPEwEAVER/2.0)"]:
                with self.subTest(field=field, value=value):
                    self.assertTrue(matches({field: value}))
            for value in ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "curl/8.5.0", "Artex ceiling coating guide", "artex/1x0", "artx/2.0", "Go-http-client/1.1", ""]:
                with self.subTest(field=field, value=value):
                    event = {field: value, "url.path": "/artex/ceiling-coating", "message": "artex-enrich/1.0 antifox scopeweaver"}
                    self.assertFalse(matches(event))


class TestPublicHygiene(unittest.TestCase):
    def test_no_internal_terms_or_private_addresses(self) -> None:
        files = [RULES_NDJSON, DASHBOARD_NDJSON, ROOT / "README.md", *SRC_DIR.glob("*")]
        for f in files:
            text = f.read_text(encoding="utf-8")
            self.assertIsNone(BANNED_PUBLIC_TERMS.search(text), f"internal term in {f.name}")
            self.assertNotRegex(text, r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b", f"private address in {f.name}")


if __name__ == "__main__":
    unittest.main()
