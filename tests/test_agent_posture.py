import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "tests" / "fixtures" / "agent_posture.json").read_text(encoding="utf-8"))


def flatten(obj, prefix=""):
    out = {}
    for key, value in obj.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            out.update(flatten(value, name))
        else:
            out[name] = value
    return out


class Parser:
    def __init__(self, expr, event, elastic=False):
        self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[():]|[^\s()=:]+|=', expr)
        # Splunk separator is =; Elastic KQL separator is :.
        if not elastic:
            self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[()=]|[^\s()=]+', expr)
        else:
            self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[():]|[^\s():]+', expr)
        self.pos = 0
        self.fields = flatten(event)
        self.elastic = elastic

    def take(self):
        value = self.tokens[self.pos]
        self.pos += 1
        return value

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def compare(self, field, token):
        value = self.fields.get(field)
        if value is None:
            return False
        if isinstance(value, bool):
            value = "true" if value else "false"
        expected = token[1:-1] if token.startswith('"') else token
        pattern = ".*".join(re.escape(p) for p in expected.split("*"))
        return re.fullmatch(pattern, str(value), re.I | re.S) is not None

    def primary(self):
        token = self.take()
        if token == "(":
            result = self.either()
            assert self.take() == ")"
            return result
        field = token[1:-1] if token.startswith('"') else token
        assert self.take() == (":" if self.elastic else "=")
        token = self.take()
        if self.elastic and token == "(":
            result = self.compare(field, self.take())
            while self.peek() == "or":
                self.take()
                result = self.compare(field, self.take()) or result
            assert self.take() == ")"
            return result
        return self.compare(field, token)

    def unary(self):
        if (self.peek() or "").lower() in ("not",):
            self.take()
            return not self.unary()
        return self.primary()

    def both(self):
        result = self.unary()
        while self.peek() is not None and self.peek() != ")" and self.peek().lower() != "or":
            if self.peek().lower() == "and":
                self.take()
            right = self.unary()
            result = result and right
        return result

    def either(self):
        result = self.both()
        while (self.peek() or "").lower() == "or":
            self.take()
            right = self.both()
            result = result or right
        return result

    def run(self):
        result = self.either()
        assert self.pos == len(self.tokens), self.tokens[self.pos:]
        return result



class TestAgentPosture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = {}
        for item in DATA["catalog"]:
            path = ROOT / "detection-rules" / "src" / ("agent_" + item["slug"] + ".json")
            cls.rules[item["slug"]] = json.loads(path.read_text(encoding="utf-8"))

    def test_native_findings_and_zeek_notices(self):
        for item in DATA["catalog"]:
            rule = self.rules[item["slug"]]
            self.assertIn("remmap-*", rule["index"])
            notice = "RemMap::" + item["notice"]
            if not item["ids"]:
                self.assertEqual(rule["type"], "eql")
                self.assertIn(notice, rule["query"])
                continue
            for rid, formats in DATA["events"].items():
                for fmt in ("ecs", "watch_ecs", "elastic_sarif"):
                    with self.subTest(item=item["slug"], rid=rid, fmt=fmt):
                        self.assertEqual(Parser(rule["query"], formats[fmt], elastic=True).run(), rid in item["ids"])
            other = {"event": {"module": "other"}, "rule": {"id": item["ids"][0]}}
            self.assertFalse(Parser(rule["query"], other, elastic=True).run())
            for field in ("note", "zeek.notice.note"):
                event = {"note": notice} if field == "note" else {"zeek": {"notice": {"note": notice}}}
                self.assertTrue(Parser(rule["query"], event, elastic=True).run())

    def test_risky_tool_call_patterns(self):
        query = self.rules["risky_agent_tool_calls"]["query"]
        literals = [json.loads(value) for value in re.findall(r'"(?:[^"\\]|\\.)*"', query)]
        for field in ("http.request.body.content", "message"):
            self.assertIn(field + " like ", query)
        patterns = [value for value in literals if value.startswith("*")]
        self.assertEqual(len(patterns), 8)

        def hit(raw):
            def matches(pattern):
                expression = ".*".join(re.escape(part) for part in pattern.split("*"))
                return re.fullmatch(expression, raw, re.S) is not None
            group = patterns[:4]
            return matches(group[0]) and matches(group[1]) and any(matches(p) for p in group[2:])

        for tool in ("browser_run_code_unsafe", "shell_send"):
            self.assertTrue(hit(json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": tool}}, separators=(",", ":"))))
        self.assertFalse(hit('{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_file"}}'))
        self.assertFalse(hit("Documentation mentions shell_send"))
