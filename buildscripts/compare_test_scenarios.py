#!/usr/bin/env python3
"""Compare go test -json scenario identities before and after fixture refactoring."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


def read_jsonl(path: Path):
    runs = set()
    terminals = {}
    package_failures = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        package = event.get("Package") or ""
        test = event.get("Test") or ""
        action = event.get("Action")
        if not test:
            if action == "fail" and package:
                package_failures.add(package)
            continue
        identity = f"{package}::{test}"
        if action == "run":
            runs.add(identity)
        elif action in ("pass", "fail", "skip"):
            terminals.setdefault(identity, []).append(action)
    if not terminals:
        raise ValueError(f"{path}: no test terminal events")
    return runs, terminals, package_failures


def load_ledger(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"ledger: {exc}") from exc
    if data.get("schemaVersion") != 1:
        raise ValueError(f"unsupported ledger schema version {data.get('schemaVersion')!r} (want 1)")
    renames = {}
    for item in data.get("renames", []):
        before = item.get("before")
        after = item.get("after")
        if not isinstance(before, str) or not isinstance(after, str) or not before or not after:
            raise ValueError("ledger rename entries require non-empty before/after strings")
        renames[before] = after
    return renames, data.get("semanticRows", [])


def findings_for_side(side, runs, terminals):
    findings = []
    for identity in sorted(runs):
        if identity not in terminals:
            findings.append({"kind": "missing_terminal", "side": side, "identity": identity})
    for identity in sorted(terminals):
        statuses = terminals[identity]
        if len(statuses) > 1:
            findings.append({"kind": "duplicate_terminal", "side": side, "identity": identity, "statuses": statuses})
    return findings


def compare(before_path: Path, after_path: Path, ledger_path: Path):
    before_runs, before_terminals, before_package_failures = read_jsonl(before_path)
    after_runs, after_terminals, after_package_failures = read_jsonl(after_path)
    renames, semantic_rows = load_ledger(ledger_path)

    before_status = {identity: statuses[0] for identity, statuses in before_terminals.items()}
    after_status = {identity: statuses[0] for identity, statuses in after_terminals.items()}
    findings = findings_for_side("before", before_runs, before_terminals)
    findings += findings_for_side("after", after_runs, after_terminals)
    findings += [{"kind": "package_failure", "side": "before", "package": package} for package in sorted(before_package_failures)]
    findings += [{"kind": "package_failure", "side": "after", "package": package} for package in sorted(after_package_failures)]
    mapped_after = set()
    for identity in sorted(before_status):
        target = renames.get(identity, identity)
        mapped_after.add(target)
        if target not in after_status:
            findings.append({
                "kind": "missing_after",
                "identity": identity,
                "mappedIdentity": target,
                "beforeStatus": before_status[identity],
            })
        elif after_status[target] != before_status[identity]:
            findings.append({
                "kind": "status_changed",
                "identity": identity,
                "mappedIdentity": target,
                "beforeStatus": before_status[identity],
                "afterStatus": after_status[target],
            })
    added = sorted(identity for identity in after_status if identity not in mapped_after)
    findings.sort(key=lambda item: (item["kind"], item.get("identity", ""), item.get("mappedIdentity", "")))
    return {
        "schemaVersion": 1,
        "findings": findings,
        "added": added,
        "semanticRows": semantic_rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    compare_parser = sub.add_parser("compare")
    compare_parser.add_argument("--before", required=True, type=Path)
    compare_parser.add_argument("--after", required=True, type=Path)
    compare_parser.add_argument("--ledger", required=True, type=Path)
    compare_parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = compare(args.before, args.after, args.ledger)
    except (OSError, ValueError) as exc:
        print(f"compare_test_scenarios: {exc}", file=sys.stderr)
        return 1
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    args.output.write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
