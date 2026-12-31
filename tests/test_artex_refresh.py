"""Evaluate the restricted EQL subset used by the additional ARTEX rules."""

import json
import re
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "detection-rules" / "src"
CASES = {'aof_artex_assessment_user_agent': {'kind': 'assessment', 'severity': 'low', 'refs': ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['ARTEX-Assessment/1.0', 'artex-assessment/1.0 (engagement=FS-17)'], 'negative': ['Mozilla/5.0', 'ARTEX-Assessment/2.0', 'ARTEX-Assessment/1x0', 'artex-detector', '']}, 'aof_artex_browser_user_agent': {'kind': 'browser', 'severity': 'medium', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900', 'Mozilla/5.0 (compatible; ARTEX-I42)'], 'negative': ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 artex-index', 'Mozilla/5.0 artex-i', 'Mozilla/5.0 myartex-i12', 'Mozilla/5.0 artex-i12abc', 'curl/8.5.0 artex-i8900', 'Mozilla/5.0 artex-detector', '']}, 'aof_artex_docker_user_agent': {'kind': 'docker', 'severity': 'high', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['artex-fc-http/1.0', 'ARTEX-CHAIN-DIAL/1.0'], 'negative': ['Docker-Client/27.0 (linux)', 'artex-fc-http/2.0', 'artex-chain-dial/1x0', 'artex-fc-http/1.01', 'Mozilla/5.0', '']}, 'aof_artex_docker_api_ports': {'kind': 'ports', 'severity': 'critical', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['artex-fc-http/1.0', 'ARTEX-CHAIN-DIAL/1.0'], 'negative': ['Docker-Client/27.0 (linux)', 'artex-fc-http/2.0', 'Mozilla/5.0', '']}, 'aof_artex_task_directory_process': {'kind': 'process', 'severity': 'low', 'refs': ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['/app/data/tasks/4/i120044', '/app/data/tasks/4/i120044/output.json', 'tasks/12/i3/run.sh'], 'negative': ['/app/data/tasks/4/shared/output.json', '/app/data/tasks/abc/i12/file', '/app/data/tasks/4/index', '/app/data/tasks/4/i12abc/file', '/srv/mytasks/4/i12/file', '/tmp/report.txt']}}


class TestArtexRefresh(unittest.TestCase):
    def evaluate(self, slug, event):
        rule = json.loads((SRC / (slug + ".json")).read_text(encoding="utf-8"))
        query = rule["query"]
        self.assertEqual(rule["language"], "eql")
        token = re.compile(r'\s*(?:(\()|(\))|\?([a-z_.]+)\s+regex~\s+("(?:[^"\\]|\\.)*")|\?([a-z_.]+)\s+==\s+([0-9]+)|(and|or|any|where)\b)')
        tokens = []
        pos = 0
        while pos < len(query):
            m = token.match(query, pos)
            self.assertIsNotNone(m, query[pos:])
            pos = m.end()
            if m.group(1) or m.group(2):
                tokens.append(m.group(0).strip())
            elif m.group(3):
                value = event.get(m.group(3))
                tokens.append(isinstance(value, str) and re.fullmatch(json.loads(m.group(4)), value, re.IGNORECASE | re.DOTALL) is not None)
            elif m.group(5):
                tokens.append(event.get(m.group(5)) == int(m.group(6)))
            elif m.group(7) in ("and", "or"):
                tokens.append(m.group(7))
        idx = 0

        def parse_or():
            nonlocal idx
            value = parse_and()
            while idx < len(tokens) and tokens[idx] == "or":
                idx += 1
                right = parse_and()
                value = value or right
            return value

        def parse_and():
            nonlocal idx
            value = atom()
            while idx < len(tokens) and tokens[idx] == "and":
                idx += 1
                right = atom()
                value = value and right
            return value

        def atom():
            nonlocal idx
            value = tokens[idx]
            idx += 1
            if value == "(":
                value = parse_or()
                self.assertEqual(tokens[idx], ")")
                idx += 1
            return value

        result = parse_or()
        self.assertEqual(idx, len(tokens))
        return bool(result)

    def test_positive(self):
        for slug, case in CASES.items():
            fields = ["process.command_line", "process.working_directory"] if case["kind"] == "process" else ["user_agent.original", "user_agent"]
            ports = [{f: p} for f in ("destination.port", "url.port") for p in (2375, 2376)] if case["kind"] == "ports" else [{}]
            for field in fields:
                for value in case["positive"]:
                    for port in ports:
                        with self.subTest(slug=slug, field=field, value=value, port=port):
                            self.assertTrue(self.evaluate(slug, {field: value, **port}))

    def test_negative(self):
        for slug, case in CASES.items():
            fields = ["process.command_line", "process.working_directory"] if case["kind"] == "process" else ["user_agent.original", "user_agent"]
            port = {"destination.port": 2375} if case["kind"] == "ports" else {}
            for field in fields:
                for value in case["negative"]:
                    with self.subTest(slug=slug, field=field, value=value):
                        self.assertFalse(self.evaluate(slug, {field: value, **port}))
            for value in case["positive"]:
                self.assertFalse(self.evaluate(slug, {"message": value, "url.path": value, **port}))
            if case["kind"] == "ports":
                for port in ({}, {"destination.port": 443}, {"destination.port": 23750}, {"source.port": 2375}):
                    self.assertFalse(self.evaluate(slug, {"user_agent.original": "artex-chain-dial/1.0", **port}))

    def test_metadata(self):
        for slug, case in CASES.items():
            rule = json.loads((SRC / (slug + ".json")).read_text(encoding="utf-8"))
            self.assertEqual(rule["severity"], case["severity"])
            self.assertEqual(rule["references"], case["refs"])
            self.assertTrue(rule["false_positives"])


if __name__ == "__main__":
    unittest.main()
