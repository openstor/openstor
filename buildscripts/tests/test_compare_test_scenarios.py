import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "buildscripts/compare_test_scenarios.py"


def event(action, package, test):
    return json.dumps({"Action": action, "Package": package, "Test": test})


def write_jsonl(path, rows):
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


class CompareTestScenariosTests(unittest.TestCase):
    def run_compare(self, before, after, ledger, output):
        return subprocess.run(
            ["python3", str(SCRIPT), "compare", "--before", str(before), "--after", str(after),
             "--ledger", str(ledger), "--output", str(output)],
            capture_output=True, text=True,
        )

    def test_dynamic_subtests_rename_and_added_identity(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before, after, ledger, output = root / "before.jsonl", root / "after.jsonl", root / "ledger.json", root / "out.json"
            write_jsonl(before, [
                event("run", "p", "TestOld"), event("pass", "p", "TestOld"),
                event("run", "p", "TestOld/sub"), event("pass", "p", "TestOld/sub"),
            ])
            write_jsonl(after, [
                event("run", "p", "TestNew"), event("pass", "p", "TestNew"),
                event("run", "p", "TestNew/sub"), event("pass", "p", "TestNew/sub"),
                event("run", "p", "TestAdded"), event("pass", "p", "TestAdded"),
            ])
            ledger.write_text(json.dumps({"schemaVersion": 1, "renames": [
                {"before": "p::TestOld", "after": "p::TestNew"},
                {"before": "p::TestOld/sub", "after": "p::TestNew/sub"},
            ]}), encoding="utf-8")
            result = self.run_compare(before, after, ledger, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data["schemaVersion"], 1)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["added"], ["p::TestAdded"])

    def test_missing_skip_missing_terminal_duplicate_and_status_change(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before, after, ledger, output = root / "before.jsonl", root / "after.jsonl", root / "ledger.json", root / "out.json"
            write_jsonl(before, [
                event("run", "p", "TestSkip"), event("skip", "p", "TestSkip"),
                event("run", "p", "TestStatus"), event("pass", "p", "TestStatus"),
                event("run", "p", "TestOpen"),
            ])
            write_jsonl(after, [
                event("run", "p", "TestStatus"), event("fail", "p", "TestStatus"),
                event("run", "p", "TestDup"), event("pass", "p", "TestDup"), event("pass", "p", "TestDup"),
            ])
            ledger.write_text(json.dumps({"schemaVersion": 1, "renames": []}), encoding="utf-8")
            result = self.run_compare(before, after, ledger, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            findings = json.loads(output.read_text(encoding="utf-8"))["findings"]
            kinds = {item["kind"] for item in findings}
            self.assertIn("missing_after", kinds)
            self.assertIn("missing_terminal", kinds)
            self.assertIn("duplicate_terminal", kinds)
            self.assertIn("status_changed", kinds)
            self.assertTrue(any(item.get("identity") == "p::TestSkip" for item in findings))

    def test_rejects_empty_capture_and_reports_package_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before, after, ledger, output = root / "before.jsonl", root / "after.jsonl", root / "ledger.json", root / "out.json"
            ledger.write_text(json.dumps({"schemaVersion": 1, "renames": []}), encoding="utf-8")
            before.write_text("", encoding="utf-8")
            write_jsonl(after, [event("run", "p", "TestA"), event("pass", "p", "TestA")])
            result = self.run_compare(before, after, ledger, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("terminal", (result.stderr + result.stdout).lower())

            write_jsonl(before, [event("run", "p", "TestA"), event("pass", "p", "TestA")])
            write_jsonl(after, [event("run", "p", "TestA"), event("pass", "p", "TestA"),
                                json.dumps({"Action": "fail", "Package": "p"})])
            result = self.run_compare(before, after, ledger, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            findings = json.loads(output.read_text(encoding="utf-8"))["findings"]
            self.assertTrue(any(item["kind"] == "package_failure" and item["package"] == "p" for item in findings))

    def test_rejects_schema_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            before, after, ledger, output = root / "before.jsonl", root / "after.jsonl", root / "ledger.json", root / "out.json"
            write_jsonl(before, [event("run", "p", "TestA"), event("pass", "p", "TestA")])
            write_jsonl(after, [event("run", "p", "TestA"), event("pass", "p", "TestA")])
            ledger.write_text(json.dumps({"schemaVersion": 2, "renames": []}), encoding="utf-8")
            result = self.run_compare(before, after, ledger, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("schema", (result.stderr + result.stdout).lower())


if __name__ == "__main__":
    unittest.main()
