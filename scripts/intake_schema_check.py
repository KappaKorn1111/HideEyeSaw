#!/usr/bin/env python3
"""Validate real HideEyeSaw intake output against the published JSON Schemas.

Runs the intake CLI over accepted, quarantined, and rejected synthetic inputs and
checks every result, manifest, and chain-of-custody event it produces.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from schema_registry import ROOT, build_registry, find_entity_schema, validator_for_schema


def run_intake(command: dict) -> dict:
    process = subprocess.run(
        ["cargo", "run", "--quiet", "-p", "hideeyesaw-artifact-intake", "--bin", "hideeyesaw-intake", "--", "-"],
        cwd=ROOT,
        input=json.dumps(command),
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        raise RuntimeError(f"{command['command']} failed: {process.stdout}{process.stderr}")
    return json.loads(process.stdout)["result"]


def main() -> int:
    print("+ intake-schema-check: validating real intake output")
    registry = build_registry()
    validators = {}
    for name in ("intake-result", "intake-manifest", "chain-of-custody-event"):
        schema = json.loads(find_entity_schema(ROOT / "schemas" / name / "v1").read_text(encoding="utf-8"))
        validators[name] = validator_for_schema(schema, registry)

    errors: list[str] = []

    def check(name: str, label: str, document: dict) -> None:
        errors.extend(
            f"{label} ({name}) {error.json_path}: {error.message}"
            for error in validators[name].iter_errors(document)
        )

    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch)
        evidence = base / "evidence"
        tree = evidence / "tree"
        tree.mkdir(parents=True)
        (tree / "note.txt").write_text("synthetic", encoding="utf-8")
        files = {
            "ok.json": '{"a": 1, "a": 2}',
            "ok.xml": "<a><b/></a>",
            "ok.csv": "a,b\n=1+1,2\n3\n",
            "bad.json": '{"a":',
            "bad.xml": "<a>",
            "unknown.bin": "no recognizable format",
        }
        for name, text in files.items():
            (evidence / name).write_text(text, encoding="utf-8")
        with zipfile.ZipFile(evidence / "ok.zip", "w") as archive:
            archive.writestr("member.txt", "synthetic")

        cases = [
            ("ok.json", "file", "accepted"),
            ("ok.xml", "file", "accepted"),
            ("ok.csv", "file", "accepted"),
            ("ok.zip", "archive", "accepted"),
            ("tree", "directory", "accepted"),
            ("bad.json", "file", "quarantined"),
            ("bad.xml", "file", "quarantined"),
            ("unknown.bin", "file", "quarantined"),
            ("../evidence", "directory", "accepted"),
            ("..", "directory", "rejected"),
            ("missing.json", "file", "failed"),
        ]
        workspace = base / "workspace"
        quarantine = workspace / "quarantine"
        pending = []
        for name, source_type, expected in cases:
            output = run_intake(
                {
                    "command": "intake_artifact",
                    "workspace": str(workspace),
                    "request": {
                        "source_type": source_type,
                        "source_reference": str((evidence / name).resolve()),
                        "declared_filename": Path(name).name.strip(".") or "directory",
                        "declared_media_type": "",
                        "authorization": {
                            "case_id": "CASE-SCHEMA",
                            "actor_id": "schema-check",
                            "authorized_root": str(evidence),
                        },
                        "collection_method": "synthetic-fixture",
                    },
                }
            )
            state = output["result"]["lifecycle_state"]
            if state != expected:
                errors.append(f"{name}: expected {expected}, got {state}: {output['result']['errors']}")
            check("intake-result", name, output["result"])
            if state == "quarantined":
                pending.append(output["result"]["quarantine_id"])

        for command, quarantine_id in zip(("release_quarantine", "reject_quarantine"), pending):
            run_intake(
                {
                    "command": command,
                    "quarantine_root": str(quarantine),
                    "quarantine_id": quarantine_id,
                    "actor_id": "reviewer",
                    "justification": "synthetic review",
                }
            )

        manifests = sorted((quarantine / "manifests").glob("*.intake.json"))
        events = sorted((quarantine / "audit" / "custody").glob("*/*.json"))
        if len(manifests) != len(cases):
            errors.append(f"expected {len(cases)} manifests, found {len(manifests)}")
        for path in manifests:
            check("intake-manifest", path.name, json.loads(path.read_text(encoding="utf-8")))
        seen = set()
        for path in events:
            event = json.loads(path.read_text(encoding="utf-8"))
            seen.add(event["event_type"])
            check("chain-of-custody-event", f"{path.parent.name}/{path.name}", event)
        for event_type in ("released", "rejected", "quarantined", "imported", "lifecycle_transition"):
            if event_type not in seen:
                errors.append(f"no {event_type} custody event was produced")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"intake-schema-check OK ({len(cases)} results, {len(manifests)} manifests, {len(events)} custody events)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
