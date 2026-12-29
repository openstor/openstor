import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "buildscripts/check_package_boundaries.py"
LEDGER_PATH = ROOT / "buildscripts/architecture-ledger.json"
CONTRACT_PATH = ROOT / "buildscripts/public-package-contract.json"


def load_checker():
    spec = importlib.util.spec_from_file_location("check_package_boundaries", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BoundaryGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ck = load_checker()
        cls.ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def evaluate(self, graph, mode="target", ledger=None):
        return self.ck.evaluate_graph(graph, ledger or copy.deepcopy(self.ledger), mode)

    def test_valid_target_edges_pass(self):
        graph = {
            "cmd": {"internal/server"},
            "internal/server": {"internal/storage/xl"},
            "internal/storage/xl": {"internal/metacache"},
            "internal/metacache": {"internal/storage/xlmeta"},
            "internal/storage/xlmeta": {"pkg/osxl"},
            "pkg/osxl": set(),
            "internal/storage/types": {"internal/storage/lock", "pkg/hash"},
            "pkg/hash": set(),
            "internal/storage/lock": set(),
        }
        result = self.evaluate(graph)
        self.assertEqual(result["unexpected"], [])

    def test_direct_upward_import_rejected(self):
        graph = {
            "internal/storage/types": {"internal/crypto"},
            "internal/crypto": set(),
        }
        result = self.evaluate(graph)
        keys = {item["key"] for item in result["unexpected"]}
        self.assertIn("direct:internal/storage/types->internal/crypto", keys)

    def test_transitive_upward_import_path_rejected(self):
        graph = {
            "internal/storage/types": {"pkg/bucket/replication"},
            "pkg/bucket/replication": {"pkg/auth"},
            "pkg/auth": {"cmd/jwt"},
            "cmd/jwt": set(),
        }
        result = self.evaluate(graph)
        matches = [item for item in result["unexpected"]
                   if item["key"] == "transitive:internal/storage/types=>cmd/jwt"]
        self.assertTrue(matches, result)
        self.assertEqual(matches[0]["path"][0], "internal/storage/types")
        self.assertEqual(matches[0]["path"][-1], "cmd/jwt")

    def test_fs_xl_cross_imports_rejected(self):
        graph = {
            "internal/storage/fs": {"internal/storage/xl"},
            "internal/storage/xl": {"internal/storage/fs"},
        }
        result = self.evaluate(graph)
        keys = {item["key"] for item in result["unexpected"]}
        self.assertIn("direct:internal/storage/fs->internal/storage/xl", keys)
        self.assertIn("direct:internal/storage/xl->internal/storage/fs", keys)

    def test_pkg_osxl_internal_import_rejected(self):
        graph = {"pkg/osxl": {"internal/storage/types"}, "internal/storage/types": set()}
        result = self.evaluate(graph)
        keys = {item["key"] for item in result["unexpected"]}
        self.assertIn("direct:pkg/osxl->internal/storage/types", keys)

    def test_baseline_ratchet_accepts_known_and_rejects_new_violations(self):
        ledger = copy.deepcopy(self.ledger)
        ledger["baseline"]["knownViolations"] = [
            {"key": "direct:pkg/auth->cmd/jwt"},
            {"key": "transitive:pkg/bucket/replication=>cmd/jwt"},
        ]
        ledger["dag"]["phases"]["baseline"]["allowBaselineKnownViolations"] = True
        graph = {
            "pkg/bucket/replication": {"pkg/auth"},
            "pkg/auth": {"cmd/jwt"},
            "cmd/jwt": set(),
        }
        result = self.evaluate(graph, mode="baseline", ledger=ledger)
        self.assertEqual(result["unexpected"], [])

        added = copy.deepcopy(graph)
        added["pkg/bucket/replication"].add("internal/crypto")
        added["internal/crypto"] = set()
        result = self.evaluate(added, mode="baseline", ledger=ledger)
        keys = {item["key"] for item in result["unexpected"]}
        self.assertIn("direct:pkg/bucket/replication->internal/crypto", keys)

        reduced = {"pkg/bucket/replication": set(), "pkg/auth": set(), "cmd/jwt": set()}
        self.assertEqual(self.evaluate(reduced, mode="baseline", ledger=ledger)["unexpected"], [])

    def test_phase_scoped_cmd_edges_and_phase5_cleanup(self):
        graph = {"cmd": {"internal/storage/types"}, "internal/storage/types": set()}
        self.assertEqual(self.evaluate(graph, mode="4")["unexpected"], [])
        keys = {item["key"] for item in self.evaluate(graph, mode="5")["unexpected"]}
        self.assertIn("direct:cmd->internal/storage/types", keys)

        osxl_graph = {"cmd": {"pkg/osxl"}, "pkg/osxl": set()}
        self.assertEqual(self.evaluate(osxl_graph, mode="1")["unexpected"], [])
        keys = {item["key"] for item in self.evaluate(osxl_graph, mode="target")["unexpected"]}
        self.assertIn("direct:cmd->pkg/osxl", keys)

    def test_server_only_internal_package_boundaries(self):
        graph = {
            "internal/iamauthz": {"internal/policyeval"},
            "internal/policyeval": set(),
            "internal/healthconvert": set(),
            "internal/iam": {"internal/iamauthz"},
            "internal/adminapi": {"internal/iamauthz", "internal/healthconvert"},
            "internal/s3api": {"internal/iamauthz", "internal/policyeval"},
            "internal/storage/xl": {"internal/healthconvert"},
            "pkg/bucket/policy": {"internal/policyeval"},
        }
        self.assertEqual(self.evaluate(graph)["unexpected"], [])

        upward = {"internal/iamauthz": {"internal/server"}, "internal/server": set()}
        keys = {item["key"] for item in self.evaluate(upward)["unexpected"]}
        self.assertIn("direct:internal/iamauthz->internal/server", keys)

        public = {"pkg/bucket/policy": {"internal/iamauthz"}, "internal/iamauthz": set()}
        keys = {item["key"] for item in self.evaluate(public)["unexpected"]}
        self.assertIn("direct:pkg/bucket/policy->internal/iamauthz", keys)


class Phase0LedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def test_ledger_covers_every_cmd_file_and_required_symbols(self):
        ledger_paths = {entry["path"] for entry in self.ledger["files"]}
        self.assertEqual(len(ledger_paths), 422)
        self.assertIn("cmd/xl-storage-format-v1.go", ledger_paths)
        self.assertTrue(all(
            entry["disposition"] == "delete" or entry["target"]
            for entry in self.ledger["files"]
        ))
        endpoint = next(entry for entry in self.ledger["files"] if entry["path"] == "cmd/endpoint.go")
        self.assertIn("type:Endpoint", endpoint["symbols"])
        self.assertIn("type:PoolEndpoints", endpoint["symbols"])
        self.assertNotIn("type:Endpoint", next(entry for entry in self.ledger["files"] if entry["path"] == "cmd/storage-interface.go")["symbols"])
        method_pairs = {(item["receiver"], item["method"]) for item in self.ledger["externalReceiverMethods"]}
        for required in [
            ("FileInfo", "IsValid"), ("FileInfo", "ToObjectInfo"),
            ("ObjectInfo", "DecryptedSize"), ("ObjectInfo", "GetActualSize"),
            ("GetObjectReader", "Read"), ("PutObjReader", "WithEncryption"),
            ("TransitionedObject", "valid"), ("xlStorage", "WalkDir"),
            ("storageRESTServer", "WalkDirHandler"), ("erasureObjects", "listPath"),
        ]:
            self.assertIn(required, method_pairs)
        self.assertTrue(self.ledger["generatedCodecs"])
        self.assertEqual(self.ledger["baseline"]["cmdGoFiles"], 422)
        self.assertEqual(self.ledger["baseline"]["cmdProductionFiles"], 241)
        self.assertEqual(self.ledger["baseline"]["cmdTestFiles"], 181)
        self.assertEqual(self.ledger["baseline"]["cmdGeneratedFiles"], 9)
        self.assertGreater(self.ledger["baseline"]["globalIdentifierCount"], 0)

    def test_phase_scoped_dag_and_cli_contract_are_pinned(self):
        known = {item["key"] for item in self.ledger["baseline"]["knownViolations"]}
        self.assertIn("direct:pkg/auth->cmd/jwt", known)
        for removed in (
            "direct:cmd->pkg/bandwidth",
            "direct:cmd->pkg/bucket/policy/condition",
            "direct:cmd->pkg/iam/policy",
            "direct:cmd->pkg/madmin",
            "direct:cmd->pkg/trace",
            "transitive:pkg/madmin=>cmd/jwt",
        ):
            self.assertNotIn(removed, known)
        rules = {rule["sourcePrefix"]: rule for rule in self.ledger["dag"]["targetRules"]}
        for package in ("internal/iamauthz", "internal/policyeval", "internal/healthconvert"):
            self.assertIn(package, rules)
        self.assertIn("internal/policyeval", rules["internal/iamauthz"]["allowedProjectPrefixes"])
        self.assertNotIn("pkg/madmin", rules["internal/storage/types"]["allowedProjectPrefixes"])
        phases = self.ledger["dag"]["phases"]
        self.assertIn({"sourcePrefix": "cmd", "targetPrefix": "pkg/osxl"}, phases["1"]["extraEdges"])
        self.assertIn({"sourcePrefix": "cmd", "targetPrefix": "internal/"}, phases["4"]["extraEdges"])
        self.assertEqual(phases["5"]["extraEdges"], [])
        self.assertFalse(phases["5"]["allowBaselineKnownViolations"])
        self.assertEqual(self.contract["directPublicPackages"], [])
        self.assertEqual(self.contract["serverOnlyInternalPackages"], [
            "internal/iamauthz", "internal/policyeval", "internal/healthconvert",
        ])
        self.assertEqual(self.contract["futurePublicPackages"][0]["path"], "pkg/osxl")
        for mode in ("baseline", "0", "1", "2", "3", "4", "5", "target"):
            self.assertEqual(self.contract["cliGate"]["transitiveCmdAllowedByMode"][mode], [])
        self.assertEqual(self.contract["cliGate"]["approvedInternalFoundation"], [])
        self.assertTrue(self.contract["cliGate"]["forbidServerModuleDependency"])


class MutableStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ck = load_checker()
        cls.ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        cls.helper = ROOT / "buildscripts/checkmutablestate.go"

    def make_go_file(self, root, rel, text):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_ast_helper_detects_non_global_var_and_service_locator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_go_file(root, "pkg/demo/service.go", """package demo

var registry = map[string]int{}

func GetGlobalService() map[string]int {
    return registry
}
""")
            actual = self.ck.scan_mutable_state(root, ["pkg"], helper_path=self.helper)
            self.assertEqual(actual["mutableVars"], [{
                "package": "pkg/demo", "file": "pkg/demo/service.go",
                "name": "registry", "line": 3, "exported": False, "generated": False,
            }])
            self.assertEqual(actual["serviceLocators"], [{
                "package": "pkg/demo", "file": "pkg/demo/service.go",
                "name": "GetGlobalService", "line": 5, "pattern": "global_service_locator",
            }])

            ledger = copy.deepcopy(self.ledger)
            ledger["target"]["mutableStateAllowlist"] = []
            ledger["target"]["serviceLocatorAllowlist"] = []
            errors = self.ck.evaluate_mutable_state(actual, ledger, "target")
            self.assertTrue(any("registry" in error for error in errors), errors)
            self.assertTrue(any("GetGlobalService" in error for error in errors), errors)

    def test_baseline_mutable_state_ratchet_allows_only_recorded_entries(self):
        ledger = copy.deepcopy(self.ledger)
        ledger["baseline"]["mutableState"] = [{
            "package": "cmd", "file": "cmd/example.go", "name": "recordedState"
        }]
        ledger["baseline"]["serviceLocators"] = []
        actual = {"mutableVars": [{
            "package": "cmd", "file": "cmd/example.go", "name": "recordedState",
            "line": 3, "exported": False, "generated": False,
        }], "serviceLocators": []}
        self.assertEqual(self.ck.evaluate_mutable_state(actual, ledger, "baseline"), [])

        actual["mutableVars"].append({
            "package": "cmd", "file": "cmd/example.go", "name": "newState",
            "line": 4, "exported": False, "generated": False,
        })
        errors = self.ck.evaluate_mutable_state(actual, ledger, "baseline")
        self.assertTrue(any("newState" in error for error in errors), errors)

    def test_target_allowlist_requires_explicit_exception_for_generated_var(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_go_file(root, "pkg/demo/generated.go", """// Code generated by test. DO NOT EDIT.

package demo

var generatedTable = [...]int{1}
""")
            actual = self.ck.scan_mutable_state(root, ["pkg"], helper_path=self.helper)
            self.assertTrue(actual["mutableVars"][0]["generated"])

            ledger = copy.deepcopy(self.ledger)
            ledger["target"]["mutableStateAllowlist"] = []
            ledger["target"]["serviceLocatorAllowlist"] = []
            self.assertTrue(self.ck.evaluate_mutable_state(actual, ledger, "target"))

            ledger["target"]["mutableStateAllowlist"] = [{
                "package": "pkg/demo",
                "file": "pkg/demo/generated.go",
                "name": "generatedTable",
            }]
            self.assertEqual(self.ck.evaluate_mutable_state(actual, ledger, "target"), [])


class PublicPackageContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ck = load_checker()
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def make_package(self, root, pkg):
        path = root / pkg / "doc.go"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("package stub\n", encoding="utf-8")

    def test_missing_public_package_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for future in self.contract["futurePublicPackages"]:
                if future["path"] != "pkg/osxl":
                    self.make_package(root, future["path"])
            for pkg in self.contract["serverOnlyInternalPackages"]:
                self.make_package(root, pkg)
            errors = self.ck.validate_server_public_packages(root, self.contract, "1")
            self.assertTrue(any("pkg/osxl" in error for error in errors), errors)

            self.make_package(root, "pkg/osxl")
            self.assertEqual(self.ck.validate_server_public_packages(root, self.contract, "1"), [])

            internal = root / "internal/iamauthz/doc.go"
            internal.unlink()
            internal.parent.rmdir()
            errors = self.ck.validate_server_public_packages(root, self.contract, "1")
            self.assertTrue(any("internal/iamauthz" in error for error in errors), errors)

    def test_public_internal_edges_are_restricted(self):
        graph = {
            "pkg/bucket/policy": {"internal/policyeval"},
            "internal/policyeval": set(),
            "pkg/auth": {"internal/logger"},
            "internal/logger": set(),
        }
        errors = self.ck.validate_public_internal_edges(graph, self.contract)
        self.assertTrue(any("pkg/auth -> internal/logger" in error for error in errors), errors)
        self.assertFalse(any("pkg/bucket/policy" in error for error in errors), errors)

    def test_cli_direct_import_contract_requires_zero_server_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.go").write_text("package main\n\nfunc main() {}\n",
                                          encoding="utf-8")
            direct = self.ck.scan_cli_direct_imports(root, self.contract["module"])
            self.assertEqual(direct, set())
            self.assertEqual(self.ck.validate_cli_direct_imports(direct, self.contract), [])

            (root / "cmd_import.go").write_text(
                'package main\n\nimport _ "github.com/openstor/openstor/cmd/config"\n',
                encoding="utf-8",
            )
            direct = self.ck.scan_cli_direct_imports(root, self.contract["module"])
            errors = self.ck.validate_cli_direct_imports(direct, self.contract)
            self.assertTrue(any("forbidden direct CLI imports from cmd/" in error for error in errors), errors)

            (root / "cmd_import.go").unlink()
            (root / "main.go").write_text(
                'package main\n\nimport _ "github.com/openstor/openstor/pkg/console"\n\nfunc main() {}\n',
                encoding="utf-8",
            )
            direct = self.ck.scan_cli_direct_imports(root, self.contract["module"])
            errors = self.ck.validate_cli_direct_imports(direct, self.contract)
            self.assertTrue(any("unexpected CLI direct server imports" in error for error in errors), errors)

    def test_cli_transitive_contract_requires_zero_server_dependencies(self):
        self.assertEqual(self.ck.evaluate_cli_transitive_dependencies(
            [], self.contract, "target"), [])
        for mode in ("baseline", "2", "target"):
            for dep in ("pkg/auth", "pkg/bucket/policy", "cmd/jwt", "internal/jwt", "internal/iamauthz"):
                with self.subTest(mode=mode, dep=dep):
                    errors = self.ck.evaluate_cli_transitive_dependencies([dep], self.contract, mode)
                    self.assertTrue(any(dep in error for error in errors), errors)

    def test_cli_go_mod_rejects_server_module_dependency(self):
        module = self.contract["module"]
        self.assertTrue(self.ck.go_mod_references_module(
            "module x\nrequire github.com/openstor/openstor v0.0.1\n", module))
        self.assertTrue(self.ck.go_mod_references_module(
            "module x\nreplace github.com/openstor/openstor => ../openstor\n", module))
        self.assertFalse(self.ck.go_mod_references_module(
            "module x\nrequire github.com/openstor/openstor-sdk/v8 v8.0.1\n", module))
        self.assertFalse(self.ck.go_mod_references_module(
            "module x\nrequire github.com/openstor/openstor-kits v1.0.0\n", module))

    def test_missing_cli_checkout_is_a_gate_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            errors = self.ck.run_cli_gate(ROOT, Path(tmp) / "missing-cli", self.contract, "baseline")
            self.assertTrue(errors)
            self.assertTrue(any("CLI checkout" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
