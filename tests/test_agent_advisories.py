import ast
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES = json.loads((ROOT / "tests" / "fixtures" / "agent_advisories.json").read_text(encoding="utf-8"))


def evaluate_boolean(expr, atom, check):
    values = {}

    def sub(m):
        key = "v" + str(len(values))
        values[key] = bool(check(m))
        return " " + key + " "

    expr = re.sub(atom, sub, expr)
    expr = re.sub(r"\b(?:AND|and)\b", "and", expr)
    expr = re.sub(r"\b(?:OR|or)\b", "or", expr)
    tree = ast.parse(expr.strip(), mode="eval")

    def walk(n):
        if isinstance(n, ast.Expression):
            return walk(n.body)
        if isinstance(n, ast.BoolOp):
            vals = [walk(v) for v in n.values]
            if isinstance(n.op, ast.And):
                return all(vals)
            if isinstance(n.op, ast.Or):
                return any(vals)
        if isinstance(n, ast.Name) and n.id in values:
            return values[n.id]
        raise AssertionError("Unsupported expression: " + expr)

    return walk(tree)


def full(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value, re.DOTALL) is not None


class TestAgentAdvisories(unittest.TestCase):
    def load(self, slug, case):
        rule = json.loads((ROOT / "detection-rules" / "src" / (slug + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(rule["language"], "eql")
        self.assertTrue(rule["query"].startswith("any where "))
        expr = rule["query"][len("any where "):]
        atom = r"""\?([a-z_.]+)\s+(==|like|regex)\s+("(?:[^"\\]|\\.)*")"""

        def evaluate(event):
            def check(m):
                field, op, raw = m.groups()
                expected = json.loads(raw)
                value = event.get(field)
                if op == "==":
                    return value == expected
                if op == "like":
                    return full(".*".join(re.escape(p) for p in expected.split("*")), value)
                return full(expected, value)
            return evaluate_boolean(expr, atom, check)
        return rule, evaluate


    def test_positive_and_negative_fixtures(self):
        self.assertEqual(len(CASES), 3)
        for slug, case in CASES.items():
            rule, evaluate = self.load(slug, case)
            self.assertTrue(case["positive"])
            self.assertTrue(case["negative"])
            metadata = json.dumps(rule) if isinstance(rule, dict) else str(rule)
            self.assertIn(case["cve"], metadata)
            for kind in ("positive", "negative"):
                for event in case[kind]:
                    with self.subTest(slug=slug, kind=kind, event=event):
                        self.assertEqual(evaluate(event), kind == "positive")
