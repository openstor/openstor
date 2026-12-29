#!/usr/bin/env python3
"""Enforce OpenStor's explicit package DAG, public contracts and mutable-state ratchet.

The checker consumes the two Phase 0 manifests:
  * buildscripts/architecture-ledger.json
  * buildscripts/public-package-contract.json

It supports baseline/phase/0-5/target modes. Baseline mode is a ratchet: only
recorded violations are tolerated and new violations fail. Phase manifests add
only the explicitly listed transitional edges.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

MODULE = "github.com/openstor/openstor"
PHASES = ("baseline", "0", "1", "2", "3", "4", "5", "target")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_architecture_ledger(root: Path) -> dict:
    return load_json(root / "buildscripts/architecture-ledger.json")


def load_public_contract(root: Path) -> dict:
    return load_json(root / "buildscripts/public-package-contract.json")


def relative_package(import_path: str, module: str = MODULE) -> str | None:
    if import_path == module:
        return "."
    prefix = module + "/"
    if import_path.startswith(prefix):
        return import_path[len(prefix):]
    return None


def parse_go_list_json(text: str, module: str = MODULE) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Return (project graph, non-project imports) from a JSON object stream."""
    decoder = json.JSONDecoder()
    graph: dict[str, set[str]] = {}
    external: dict[str, set[str]] = {}
    index = 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        obj, index = decoder.raw_decode(text, index)
        source = relative_package(obj.get("ImportPath", ""), module)
        if source is None:
            continue
        project = set()
        other = set()
        for imp in obj.get("Imports", []) or []:
            rel = relative_package(imp, module)
            if rel is None:
                other.add(imp)
            else:
                project.add(rel)
        graph[source] = project
        if other:
            external[source] = other
    return graph, external


def matches_prefix(package: str, prefix: str) -> bool:
    if prefix == "":
        return True
    if prefix.endswith("/"):
        return package.startswith(prefix)
    return package == prefix or package.startswith(prefix + "/")


def matching_rule(package: str, rules: list[dict]) -> dict | None:
    matches = []
    for rule in rules:
        prefix = rule.get("sourcePrefix", "")
        if not prefix:
            continue
        if matches_prefix(package, prefix):
            matches.append(rule)
    if not matches:
        return None
    return max(matches, key=lambda item: len(item.get("sourcePrefix", "")))


def extra_edge_allowed(source: str, target: str, phase_manifest: dict) -> bool:
    for edge in phase_manifest.get("extraEdges", []):
        if matches_prefix(source, edge.get("sourcePrefix", "")) and matches_prefix(
            target, edge.get("targetPrefix", "")
        ):
            return True
    return False


def shortest_path(graph: dict[str, set[str]], source: str, is_goal) -> list[str] | None:
    queue = [source]
    previous: dict[str, str | None] = {source: None}
    head = 0
    while head < len(queue):
        node = queue[head]
        head += 1
        for nxt in sorted(graph.get(node, set())):
            if nxt in previous:
                continue
            previous[nxt] = node
            if is_goal(nxt):
                path = [nxt]
                while previous[path[-1]] is not None:
                    path.append(previous[path[-1]])
                path.reverse()
                return path
            queue.append(nxt)
    return None


def compute_violations(
    graph: dict[str, set[str]],
    ledger: dict,
    mode: str,
    external_imports: dict[str, set[str]] | None = None,
) -> list[dict]:
    dag = ledger["dag"]
    rules = dag["targetRules"]
    phase_manifest = dag["phases"][mode]
    violations: list[dict] = []
    direct_pairs: set[tuple[str, str]] = set()

    for source in sorted(graph):
        rule = matching_rule(source, rules)
        if rule is None:
            continue
        allowed = rule.get("allowedProjectPrefixes", [])
        forbidden = rule.get("forbiddenTransitivePrefixes", [])
        for target in sorted(graph.get(source, set())):
            if target == source:
                continue
            if any(matches_prefix(target, prefix) for prefix in allowed):
                continue
            if extra_edge_allowed(source, target, phase_manifest):
                continue
            key = f"direct:{source}->{target}"
            direct_pairs.add((source, target))
            violations.append({
                "key": key,
                "kind": "direct",
                "source": source,
                "target": target,
                "path": [source, target],
            })
        for forbidden_prefix in forbidden:
            if forbidden_prefix == "":
                continue
            def is_goal(candidate: str) -> bool:
                return matches_prefix(candidate, forbidden_prefix)
            path = shortest_path(
                {src: {dst for dst in deps if not extra_edge_allowed(src, dst, phase_manifest)}
                 for src, deps in graph.items()},
                source,
                is_goal,
            )
            if not path:
                continue
            target = path[-1]
            if (source, target) in direct_pairs:
                continue
            # A direct violation with the same source/target is already reported.
            if target == source:
                continue
            key = f"transitive:{source}=>{target}"
            if any(item["key"] == key for item in violations):
                continue
            violations.append({
                "key": key,
                "kind": "transitive",
                "source": source,
                "target": target,
                "path": path,
            })

        if external_imports is not None and "allowedExternalPrefixes" in rule:
            for imp in sorted(external_imports.get(source, set())):
                if rule.get("allowStandardLibrary", False) and "." not in imp.split("/")[0]:
                    continue
                if any(matches_prefix(imp, prefix) for prefix in rule.get("allowedExternalPrefixes", [])):
                    continue
                key = f"external:{source}->{imp}"
                if any(item["key"] == key for item in violations):
                    continue
                violations.append({
                    "key": key,
                    "kind": "external",
                    "source": source,
                    "target": imp,
                    "path": [source, imp],
                })

    violations.sort(key=lambda item: item["key"])
    return violations


def evaluate_graph(
    graph: dict[str, set[str]],
    ledger: dict,
    mode: str = "target",
    external_imports: dict[str, set[str]] | None = None,
) -> dict:
    if mode not in PHASES:
        raise ValueError(f"unknown mode: {mode}")
    violations = compute_violations(graph, ledger, mode, external_imports)
    phase_manifest = ledger["dag"]["phases"][mode]
    known = set()
    if phase_manifest.get("allowBaselineKnownViolations", False):
        known = {
            item["key"] if isinstance(item, dict) else item
            for item in ledger.get("baseline", {}).get("knownViolations", [])
        }
    allowed = [item for item in violations if item["key"] in known]
    unexpected = [item for item in violations if item["key"] not in known]
    return {"violations": violations, "allowed": allowed, "unexpected": unexpected}


def scan_mutable_state(root: Path, dirs: list[str], helper_path: Path | None = None) -> dict:
    helper = helper_path or (root / "buildscripts/checkmutablestate.go")
    command = ["go", "run", str(helper), "-root", str(root), *dirs]
    environment = dict(os.environ, GOWORK="off")
    result = subprocess.run(
        command,
        cwd=str(helper.resolve().parents[1]),
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(f"checkmutablestate failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def evaluate_mutable_state(actual: dict, ledger: dict, mode: str) -> list[str]:
    errors: list[str] = []
    if mode in ("baseline", "0"):
        expected_vars = {
            (item["package"], item["file"], item["name"])
            for item in ledger.get("baseline", {}).get("mutableState", [])
        }
        expected_locators = {
            (item["package"], item["file"], item["name"])
            for item in ledger.get("baseline", {}).get("serviceLocators", [])
        }
        for item in actual.get("mutableVars", []):
            key = (item["package"], item["file"], item["name"])
            if key not in expected_vars:
                errors.append(
                    "unexpected mutable package variable "
                    f"{item['package']}:{item['name']} ({item['file']}:{item['line']})"
                )
        for item in actual.get("serviceLocators", []):
            key = (item["package"], item["file"], item["name"])
            if key not in expected_locators:
                errors.append(
                    "unexpected service locator "
                    f"{item['package']}:{item['name']} ({item['file']}:{item['line']})"
                )
        return errors

    allow_vars = {
        (item["package"], item["file"], item["name"])
        for item in ledger.get("target", {}).get("mutableStateAllowlist", [])
    }
    allow_locators = {
        (item["package"], item["file"], item["name"])
        for item in ledger.get("target", {}).get("serviceLocatorAllowlist", [])
    }
    for item in actual.get("mutableVars", []):
        key = (item["package"], item["file"], item["name"])
        if key not in allow_vars:
            errors.append(
                "unapproved mutable package variable "
                f"{item['package']}:{item['name']} ({item['file']}:{item['line']})"
            )
    for item in actual.get("serviceLocators", []):
        key = (item["package"], item["file"], item["name"])
        if key not in allow_locators:
            errors.append(
                "unapproved service locator "
                f"{item['package']}:{item['name']} ({item['file']}:{item['line']})"
            )
    return errors


def phase_number(mode: str) -> int:
    if mode == "baseline":
        return 0
    if mode == "target":
        return 5
    return int(mode)


def package_present(root: Path, package: str) -> bool:
    directory = root / package
    return directory.is_dir() and any(directory.glob("*.go"))


def validate_server_public_packages(root: Path, contract: dict, mode: str) -> list[str]:
    errors: list[str] = []
    for package in contract.get("directPublicPackages", []):
        if not package_present(root, package):
            errors.append(f"missing required public package: {package}")
    for package in contract.get("serverOnlyInternalPackages", []):
        if not package_present(root, package):
            errors.append(f"missing server-only internal package: {package}")
    phase = phase_number(mode)
    for future in contract.get("futurePublicPackages", []):
        if phase >= int(future.get("requiredFromPhase", 1)):
            package = future["path"]
            if not package_present(root, package):
                errors.append(f"missing future required public package: {package}")
    return errors


def validate_public_internal_edges(graph: dict[str, set[str]], contract: dict) -> list[str]:
    approved = {
        (edge["source"], edge["target"])
        for edge in contract.get("approvedPublicInternalEdges", [])
    }
    errors: list[str] = []
    for source in sorted(graph):
        if not source.startswith("pkg/"):
            continue
        for target in sorted(graph.get(source, set())):
            if target.startswith("internal/") and (source, target) not in approved:
                errors.append(
                    f"unapproved public package internal import: {source} -> {target}"
                )
    return errors


def go_mod_references_module(text: str, module: str) -> bool:
    pattern = re.compile(r'(?:^|\s)"?' + re.escape(module) + r'"?\s')
    for line in text.splitlines():
        stripped = line.split("//", 1)[0].strip()
        if not stripped:
            continue
        if pattern.search(stripped + " "):
            return True
    return False


def scan_cli_direct_imports(cli_root: Path, module: str = MODULE) -> set[str]:
    found: set[str] = set()
    quote = re.compile(r'"([^"]+)"')
    import_line = re.compile(r'^\s*import\s+(?:[._A-Za-z][A-Za-z0-9_.]*\s+)?"([^"]+)"')
    for path in sorted(cli_root.rglob("*.go")):
        if ".git" in path.parts or "vendor" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        in_block = False
        for line in text.splitlines():
            stripped = line.strip()
            if in_block:
                found.update(match.group(1) for match in quote.finditer(line))
                if ")" in line:
                    in_block = False
                continue
            if re.match(r'^\s*import\s*\(', line):
                in_block = True
                continue
            match = import_line.match(line)
            if match:
                found.add(match.group(1))
    prefix = module + "/"
    return {item[len(prefix):] for item in found if item.startswith(prefix)}


def validate_cli_direct_imports(direct: set[str], contract: dict) -> list[str]:
    errors: list[str] = []
    required = set(contract.get("directPublicPackages", []))
    for prefix in contract.get("forbiddenDirectPrefixes", []):
        bad = sorted(item for item in direct if matches_prefix(item, prefix))
        if bad:
            errors.append(f"forbidden direct CLI imports from {prefix}: {', '.join(bad)}")
    missing = sorted(required - direct)
    if missing and contract.get("cliGate", {}).get("requireExactDirectPublicPackages", True):
        errors.append(f"missing required CLI direct public packages: {', '.join(missing)}")
    extra = sorted(item for item in direct - required if not item.startswith(tuple(contract.get("forbiddenDirectPrefixes", []))))
    if extra and contract.get("cliGate", {}).get("requireExactDirectPublicPackages", True):
        errors.append(f"unexpected CLI direct server imports: {', '.join(extra)}")
    return errors


def evaluate_cli_transitive_dependencies(deps: list[str] | set[str], contract: dict, mode: str) -> list[str]:
    errors: list[str] = []
    cli_gate = contract.get("cliGate", {})
    forbid_server = bool(cli_gate.get("forbidServerModuleDependency", False))
    allowed_cmd = set(cli_gate.get("transitiveCmdAllowedByMode", {}).get(mode, []))
    approved_internal = set(cli_gate.get("approvedInternalFoundation", []))
    for dep in sorted(set(deps)):
        if forbid_server:
            errors.append(f"forbidden CLI server package dependency: {dep}")
        elif dep == "cmd" or dep.startswith("cmd/"):
            if dep not in allowed_cmd:
                errors.append(f"forbidden transitive CLI command dependency: {dep}")
        elif dep.startswith("internal/") and dep not in approved_internal:
            errors.append(f"unexpected transitive CLI internal dependency: {dep}")
    return errors


def run_cli_gate(root: Path, cli_root: Path, contract: dict, mode: str) -> list[str]:
    if not cli_root.is_dir() or not (cli_root / "go.mod").is_file():
        return [f"CLI checkout not found or missing go.mod: {cli_root}"]
    errors: list[str] = []
    direct = scan_cli_direct_imports(cli_root, contract.get("module", MODULE))
    errors.extend(validate_cli_direct_imports(direct, contract))
    if contract.get("cliGate", {}).get("forbidServerModuleDependency", False):
        go_mod = (cli_root / "go.mod").read_text(encoding="utf-8")
        module = contract.get("module", MODULE)
        if go_mod_references_module(go_mod, module):
            errors.append(f"CLI go.mod must not require or replace the server module: {module}")

    environment = dict(os.environ, GOWORK="off")
    with tempfile.TemporaryDirectory(prefix="openstor-cli-contract-") as temp:
        temp_path = Path(temp)
        modfile = temp_path / "openstor-cli.mod"
        sumfile = temp_path / "openstor-cli.sum"
        shutil.copy2(cli_root / "go.mod", modfile)
        if (cli_root / "go.sum").exists():
            shutil.copy2(cli_root / "go.sum", sumfile)

        def run(command: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
            return subprocess.run(
                command,
                cwd=str(cli_root),
                env=environment,
                capture_output=True,
                text=True,
                timeout=timeout,
            )

        edit = run([
            "go", "mod", "edit", f"-modfile={modfile}",
            f"-replace=github.com/openstor/openstor={root.resolve()}",
        ], timeout=120)
        if edit.returncode != 0:
            errors.append(f"CLI candidate replacement failed: {edit.stderr.strip()}")
            return errors

        listed = run(["go", "list", f"-modfile={modfile}", "-deps", "./..."], timeout=300)
        if listed.returncode != 0:
            errors.append(f"CLI candidate dependency listing failed: {listed.stderr.strip()}")
        else:
            module_prefix = contract.get("module", MODULE) + "/"
            deps: set[str] = set()
            for line in listed.stdout.splitlines():
                line = line.strip()
                if line.startswith(module_prefix):
                    deps.add(line[len(module_prefix):])
            errors.extend(evaluate_cli_transitive_dependencies(deps, contract, mode))

        built = run(["go", "build", f"-modfile={modfile}", "./..."], timeout=600)
        if built.returncode != 0:
            errors.append(f"CLI candidate build failed: {built.stderr.strip()[-2000:]}")
        tested = run(["go", "test", f"-modfile={modfile}", "./..."], timeout=900)
        if tested.returncode != 0:
            errors.append(f"CLI candidate tests failed: {tested.stdout.strip()[-1000:]} {tested.stderr.strip()[-1000:]}")
    return errors


def go_list_graph(root: Path, module: str = MODULE) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    result = subprocess.run(
        ["go", "list", "-json", "-deps", "./..."],
        cwd=str(root),
        env=dict(os.environ, GOWORK="off"),
        capture_output=True,
        text=True,
        timeout=300,
    )
    if result.returncode != 0:
        raise RuntimeError(f"go list failed: {result.stderr.strip()}")
    return parse_go_list_json(result.stdout, module)


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=default_root)
    parser.add_argument("--mode", choices=PHASES, default="baseline")
    parser.add_argument("--cli-root", type=Path, default=None)
    parser.add_argument("--helper", type=Path, default=None)
    args = parser.parse_args(argv)

    root = args.root.resolve()
    ledger = load_architecture_ledger(root)
    contract = load_public_contract(root)
    module = ledger.get("dag", {}).get("module", MODULE)
    cli_root = args.cli_root or (root.parent / "openstor-cli")
    helper = args.helper or (root / "buildscripts/checkmutablestate.go")

    errors: list[str] = []
    try:
        graph, external = go_list_graph(root, module)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 2
    graph_result = evaluate_graph(graph, ledger, args.mode, external)
    errors.extend(f"boundary: {item['key']} path={' -> '.join(item['path'])}"
                  for item in graph_result["unexpected"])
    print(
        f"boundary graph: {len(graph)} project packages, "
        f"{len(graph_result['violations'])} violations "
        f"({len(graph_result['allowed'])} baseline-allowed, "
        f"{len(graph_result['unexpected'])} unexpected)"
    )

    public_edge_errors = validate_public_internal_edges(graph, contract)
    errors.extend(f"public-contract: {error}" for error in public_edge_errors)
    print(f"public package internal edges: {len(public_edge_errors)} errors")

    mutable_dirs = ["cmd", "pkg", "internal"] if args.mode in ("baseline", "0") else ["pkg/osxl", "internal"]
    try:
        actual_state = scan_mutable_state(root, mutable_dirs, helper)
    except Exception as error:
        print(f"mutable-state scan failed: {error}", file=sys.stderr)
        return 2
    mutable_errors = evaluate_mutable_state(actual_state, ledger, args.mode)
    errors.extend(f"mutable-state: {error}" for error in mutable_errors)
    print(
        f"mutable state: {len(actual_state.get('mutableVars', []))} mutable vars, "
        f"{len(actual_state.get('serviceLocators', []))} service locators "
        f"({len(mutable_errors)} unexpected)"
    )

    public_errors = validate_server_public_packages(root, contract, args.mode)
    errors.extend(f"public-contract: {error}" for error in public_errors)
    print(f"public package contract: {len(public_errors)} errors")

    cli_errors = run_cli_gate(root, cli_root, contract, args.mode)
    errors.extend(f"cli-gate: {error}" for error in cli_errors)
    print(f"CLI contract gate: {len(cli_errors)} errors")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"boundary check passed in mode {args.mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
