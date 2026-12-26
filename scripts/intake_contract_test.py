#!/usr/bin/env python3
"""Run the HideEyeSaw intake CLI end to end and validate everything it writes.

Uses an encrypted vault with a throwaway key and generated inputs. Every result, manifest,
quarantine report, and custody event must satisfy the published schemas.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from jsonschema import FormatChecker
from schema_registry import ROOT, build_registry, validator_for_schema

BIN = ROOT / "target" / "debug"
REGISTRY = build_registry()


def validate(entity: str, value: dict) -> None:
    schema = REGISTRY[f"urn:hideeyesaw:schema:{entity}:v1"].contents
    validator = validator_for_schema(schema, REGISTRY).evolve(format_checker=FormatChecker())
    for error in validator.iter_errors(value):
        raise SystemExit(f"ERROR: {entity} at {list(error.absolute_path)}: {error.message[:300]}")


def cli(name: str, command: dict, *args: str) -> dict:
    done = subprocess.run(
        [BIN / name, *args, "-"], input=json.dumps(command), capture_output=True, text=True, check=False
    )
    if not done.stdout:
        raise SystemExit(f"ERROR: {name} printed no result: {done.stderr}")
    return json.loads(done.stdout)


def expect(name: str, actual: object, wanted: object) -> None:
    if actual != wanted:
        raise SystemExit(f"ERROR: {name}: expected {wanted!r}, got {actual!r}")
    print(f"+ ok {name}")


def zipped() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a/b.txt", "text")
    return out.getvalue()


def main() -> int:
    print("+ intake-contract: CLI output against schemas")
    subprocess.run(
        ["cargo", "build", "--quiet", "-p", "hideeyesaw-artifact-intake", "-p", "hideeyesaw-vault"],
        cwd=ROOT,
        check=True,
    )
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch)
        source, workspace, vault = base / "in", base / "ws", base / "vault"
        source.mkdir()
        key = base / "vault-key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))

        def vault_cli(command: dict) -> dict:
            output = cli("hideeyesaw-vault", command, str(vault), "--key-file", str(key))
            expect(f"vault {command['command']}", output["ok"], True)
            return output["result"]

        vault_cli({"command": "initialize_vault", "root": str(vault)})

        def intake(path: Path | str, kind: str = "file", limits: dict | None = None, **changes: object) -> dict:
            request = {
                "source_type": kind,
                "source_reference": str(path),
                "declared_filename": Path(path).name,
                "collection_method": "synthetic-fixture",
                "authorization": {"case_id": "CASE-1", "actor_id": "tester", "authorized_root": str(source)},
                **changes,
            }
            output = cli(
                "hideeyesaw-intake",
                {
                    "command": "intake_artifact",
                    "workspace": str(workspace),
                    "vault_root": str(vault),
                    "vault_key_file": str(key),
                    "limits": limits or {},
                    "request": request,
                },
            )
            expect(f"command ran for {Path(path).name[:40]!r}", output["ok"], True)
            validate("intake-result", output["result"]["result"])
            validate("intake-manifest", output["result"]["manifest"])
            return output["result"]["result"]

        good = {
            "a.json": b'{"a": 1, "a": 2}',
            "a.xml": b"<r>" + b"<?note x?>" * 20_000 + b"</r>",
            "a.csv": b"n,v\nx,=1+1\ny,-5\n",
            "a.zip": zipped(),
        }
        for name, body in good.items():
            (source / name).write_bytes(body)
            expect(name, intake(source / name)["lifecycle_state"], "accepted")

        deep = source.joinpath(*["d" * 200] * 5)
        deep.mkdir(parents=True)
        (deep / "long.json").write_text("{}")
        expect("path over 1,000 bytes", intake(deep / "long.json")["lifecycle_state"], "accepted")

        (source / "bad.json").write_text('{"a":')
        bad = intake(source / "bad.json")
        expect("malformed", (bad["lifecycle_state"], bad["quarantine_reason"]), ("quarantined", "malformed_json"))
        limited = intake(source / "a.csv", limits={"max_csv_row_count": 1})
        expect("limit is named", limited["triggered_limit"], "max_csv_row_count")
        expect("missing source", intake("")["lifecycle_state"], "rejected")
        expect("outside root", intake("/etc/hostname")["quarantine_reason"], "path_traversal")
        no_case = {"case_id": "", "actor_id": "", "authorized_root": None}
        expect("no authorization", intake("a.json", authorization=no_case)["lifecycle_state"], "rejected")
        for field in ("source_reference", "declared_filename", "collection_method", "notes"):
            state = intake("a.json", **{field: "x" * 5_000})["lifecycle_state"]
            expect(f"oversized {field}", state, "rejected")
        (source / "link").symlink_to("/etc/hostname")
        expect("directory", intake(source, "directory")["lifecycle_state"], "accepted")

        for artifact in vault_cli({"command": "list_artifacts"}):
            validate("artifact", artifact)
        vault_cli({"command": "validate_vault"})

        store = {"quarantine_root": str(workspace / "quarantine")}
        review = {"case_id": "CASE-1", "actor_id": "reviewer", "justification": "checked"}
        for command, item in (("release_quarantine", bad), ("reject_quarantine", limited)):
            done = cli(
                "hideeyesaw-intake",
                {"command": command, "quarantine_id": item["quarantine_id"], "review": review, **store},
            )
            expect(command, done["ok"], True)
        report = cli("hideeyesaw-intake", {"command": "list_quarantine", **store})["result"]
        validate("intake-quarantine-report", report)
        counts = [report[f"{key}_count"] for key in ("pending", "accepted_after_review", "rejected")]
        expect("report counts", counts, [1, 1, 1])
        missing = cli("hideeyesaw-intake", {"command": "list_quarantine", "quarantine_root": str(base / "no")})
        expect("missing quarantine is an error", missing["ok"], False)

        manifests = list((workspace / "manifests").glob("*.json"))
        for path in manifests:
            validate("intake-manifest", json.loads(path.read_text()))
        events = 0
        chains = [*workspace.glob("custody/*.jsonl"), *workspace.glob("quarantine/audit/*.jsonl")]
        for path in chains:
            for line in path.read_text().splitlines():
                validate("chain-of-custody-event", json.loads(line))
                events += 1
        expect("artifacts written", bool(manifests and events), True)
        print(f"intake-contract OK ({len(manifests)} manifests, {events} custody events)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
