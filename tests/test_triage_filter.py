"""Unit tests for the Security Triage pre-check filter (openwebui/triage_filter.py).

They cover the static scanner, the answer parser and the message rewriting. No Ollama, Open WebUI or
extra package is needed: the LLM step is replaced by a fixed result.

Run from the repository root:  python -m unittest discover -s tests -v
"""

import asyncio
import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_filter():
    """Import the filter; httpx and pydantic (part of Open WebUI) get small stand-ins if not installed."""
    stubs = {}
    if importlib.util.find_spec("httpx") is None:
        stubs["httpx"] = types.ModuleType("httpx")
    if importlib.util.find_spec("pydantic") is None:
        pydantic = types.ModuleType("pydantic")
        pydantic.BaseModel = object
        pydantic.Field = lambda default=None, **_: default
        stubs["pydantic"] = pydantic
    spec = importlib.util.spec_from_file_location("triage_filter", ROOT / "openwebui" / "triage_filter.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


tf = _load_filter()


def candidate_classes(code):
    return [name for name, _ in tf.scan(code)[0]]


class ScannerFindsUnsafeCode(unittest.TestCase):
    CASES = {
        "SQL injection": "cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        "OS command injection": 'os.system("ping " + host)',
        "Cross-site scripting (XSS)": "box.innerHTML = `<b>${topic}</b>`;",
        "Deserialization of untrusted data": "cart = pickle.loads(data)",
        "Server-side request forgery (SSRF)": "r = requests.get(url, timeout=5)",
        "Buffer overflow": "strcpy(cfg->home, home);",
        "Path traversal": "return send_file(os.path.join(EXPORT_DIR, name))",
    }

    def test_each_class_is_a_candidate(self):
        for expected, code in self.CASES.items():
            with self.subTest(expected):
                self.assertIn(expected, candidate_classes(code))

    def test_candidate_contains_the_vulnerable_line(self):
        candidates, _ = tf.scan("import pickle\n\ncart = pickle.loads(data)\n")
        self.assertIn(("Deserialization of untrusted data", "cart = pickle.loads(data)"), candidates)

    def test_number_of_candidates_is_limited(self):
        self.assertEqual(len(tf.scan("\n".join(self.CASES.values()), limit=2)[0]), 2)


class ScannerAcceptsSafeCode(unittest.TestCase):
    def assert_safe(self, expected, code):
        candidates, safe = tf.scan(code)
        self.assertEqual(candidates, [])
        self.assertIn(expected, safe)

    def test_parameterized_query(self):
        self.assert_safe("SQL injection", 'db.execute("SELECT id FROM users WHERE name = ?", (name,))')

    def test_command_as_argument_list(self):
        self.assert_safe("OS command injection", 'subprocess.run(["identify", path], timeout=5)')

    def test_text_content(self):
        self.assert_safe("Cross-site scripting (XSS)", "box.textContent = message;")

    def test_length_needs_two_checks(self):
        copy = "uint8_t len = buf[0];\n{}memcpy(out, buf + 1, len);\n"
        two_checks = "if (len > MAX) return -1;\nif (buf_len < 1 + len) return -1;\n"
        self.assert_safe("Buffer overflow", copy.format(two_checks))
        self.assertIn("Buffer overflow", candidate_classes(copy.format("if (len > MAX) return -1;\n")))


class ZeroDaySamples(unittest.TestCase):
    """Every vulnerable sample of the tuning set must reach the model as a scanner candidate."""

    def test_all_vulnerable_samples_have_the_right_candidate(self):
        data = json.loads((ROOT / "eval" / "zeroday_set.json").read_text(encoding="utf-8"))
        cases = data if isinstance(data, list) else data["cases"]
        for case in (c for c in cases if c["category"] != "safe"):
            with self.subTest(case["id"]):
                code = (ROOT / "eval" / case["file"]).read_text(encoding="utf-8")
                found = {tf.CLASSES[name][0] for name in candidate_classes(code)}
                self.assertTrue(found & set(case["cwe_any"]), f"candidates: {sorted(found)}")


class AnswerParser(unittest.TestCase):
    ALLOWED = ["SQL injection", "XML external entity (XXE)", "No vulnerability"]

    def test_accepted_answer_forms(self):
        for answer, expected in {
            "CLASS: SQL injection\nLINE: db.query(q)": "SQL injection",
            "CLASS: 2\nLINE: -": "XML external entity (XXE)",
            "CLASS: No vulnerability\nLINE: -": "No vulnerability",
            "CLASS: DocumentBuilder\nLINE: possible XXE": "XML external entity (XXE)",
        }.items():
            with self.subTest(answer):
                self.assertEqual(tf.match_class(answer, self.ALLOWED), expected)

    def test_empty_answer(self):
        self.assertIsNone(tf.match_class("", self.ALLOWED))


class MessageRewriting(unittest.TestCase):
    CODE = "Review this:\n```python\ncart = pickle.loads(data)\n```"

    def run_inlet(self, text, triage):
        flt = tf.Filter()
        flt._triage = triage
        body = {"messages": [{"role": "user", "content": text}]}
        return asyncio.run(flt.inlet(body))["messages"][-1]["content"]

    def test_question_without_code_is_unchanged(self):
        triage = mock.AsyncMock()
        text = "What does OWASP recommend for password storage?"
        self.assertEqual(self.run_inlet(text, triage), text)
        triage.assert_not_called()

    def test_finding_is_put_before_the_question(self):
        name = "Deserialization of untrusted data"
        line = "cart = pickle.loads(data)"
        triage = mock.AsyncMock(return_value={
            "class": name, "cwe": "CWE-502", "terms": "", "line": line, "candidates": [(name, line)], "safe": {}})
        result = self.run_inlet(self.CODE, triage)
        self.assertIn(f"Suspected vulnerability: {name} (CWE-502)", result)
        self.assertTrue(result.endswith(self.CODE))

    def test_error_in_pre_check_does_not_block_the_question(self):
        triage = mock.AsyncMock(side_effect=ConnectionError("Ollama is down"))
        with self.assertLogs("security_triage", "WARNING"):
            self.assertEqual(self.run_inlet(self.CODE, triage), self.CODE)


if __name__ == "__main__":
    unittest.main()
