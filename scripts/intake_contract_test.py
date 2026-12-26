#!/usr/bin/env python3
"""Run the HideEyeSaw intake CLI end to end and validate everything it writes.

Uses an encrypted vault with a throwaway key, generated inputs, and people enrolled through the
policy CLI. Every result, manifest,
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
from collections.abc import Callable
from pathlib import Path

from jsonschema import FormatChecker
from schema_registry import ROOT, build_registry, validator_for_schema

BIN = ROOT / "target" / "debug"
ADMINS = ["admin-a", "admin-b"]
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


def policy(database: Path, command: dict) -> dict:
    return cli("hideeyesaw-policy", command, str(database))


def with_approval(database: Path, approver: str, run: Callable[[dict], dict]) -> dict:
    """Run a command that must need approval, have someone else approve it, and run it again."""
    refused = run({})
    approval = (refused["error"] or {}).get("approval_id")
    expect("refused until approved", (refused["ok"], bool(approval)), (False, True))
    decide = {"command": "approve", "actor_id": approver, "decide_id": approval, "reason": "contract test"}
    expect("approval", policy(database, decide)["ok"], True)
    return run({"approval_id": approval})


def enroll(database: Path, subject: str, role: str) -> None:
    register = {"command": "register_subject", "subject_id": subject, "subject_type": "human_user"}
    expect(f"register {subject}", policy(database, {**register, "actor_id": ADMINS[0]})["ok"], True)
    grant = {"command": "grant_scope", "actor_id": ADMINS[0], "subject_id": subject}
    grant |= {"roles": [role], "cases": ["CASE-1"]}
    done = with_approval(database, ADMINS[1], lambda held: policy(database, {**grant, **held}))
    expect(f"{subject} is {role}", done["ok"], True)


def zipped() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a/b.txt", "text")
    return out.getvalue()


def main() -> int:
    print("+ intake-contract: CLI output against schemas")
    subprocess.run(
        ["cargo", "build", "--quiet"]
        + ["-p", "hideeyesaw-artifact-intake", "-p", "hideeyesaw-vault", "-p", "hideeyesaw-policy"],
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

        vault_cli({"command": "initialize_vault", "root": str(vault), "administrators": ADMINS})
        workspace.mkdir()
        vault_people, people = vault / "metadata" / "authorization.db", workspace / "authorization.db"
        expect("bootstrap", policy(people, {"command": "bootstrap", "administrators": ADMINS})["ok"], True)
        enroll(vault_people, "tester", "analyst")
        for subject, role in (("tester", "analyst"), ("custodian", "custodian"), ("reviewer", "reviewer")):
            enroll(people, subject, role)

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
        for scope in (("stranger", "CASE-1"), ("tester", "CASE-2")):
            other = dict(zip(("actor_id", "case_id"), scope), authorized_root=str(source))
            refused = intake(source / "bad.json", authorization=other)
            state = (refused["lifecycle_state"], refused["quarantine_reason"], refused.get("sha256"))
            expect(f"unauthorized {scope}", state, ("rejected", "unauthorized_source", None))
        for field in ("source_reference", "declared_filename", "collection_method", "notes"):
            state = intake("a.json", **{field: "x" * 5_000})["lifecycle_state"]
            expect(f"oversized {field}", state, "rejected")
        (source / "link").symlink_to("/etc/hostname")
        expect("directory", intake(source, "directory")["lifecycle_state"], "accepted")

        for artifact in vault_cli({"command": "list_artifacts", "actor_id": "tester"}):
            validate("artifact", artifact)
        vault_cli({"command": "validate_vault", "actor_id": ADMINS[0]})

        store = {"workspace": str(workspace)}
        review = {"case_id": "CASE-1", "actor_id": "custodian", "justification": "checked"}

        def decide(command: str, item: dict, held: dict) -> dict:
            decision = {"command": command, "quarantine_id": item["quarantine_id"], **store}
            return cli("hideeyesaw-intake", {**decision, "review": {**review, **held}})

        released = with_approval(people, "reviewer", lambda held: decide("release_quarantine", bad, held))
        expect("release_quarantine", released["ok"], True)
        expect("reject_quarantine", decide("reject_quarantine", limited, {})["ok"], True)
        listing = {"command": "list_quarantine", "actor_id": "custodian"}
        report = cli("hideeyesaw-intake", {**listing, **store})["result"]
        validate("intake-quarantine-report", report)
        counts = [report[f"{key}_count"] for key in ("pending", "accepted_after_review", "rejected")]
        expect("report counts", counts, [1, 1, 1])
        missing = cli("hideeyesaw-intake", {**listing, "workspace": str(base / "no")})
        expect("missing quarantine is an error", missing["ok"], False)
        expect("nothing is created for it", (base / "no").exists(), False)
        hidden = cli("hideeyesaw-intake", {**listing, **store, "actor_id": "tester"})
        expect("quarantine needs a custodian", hidden["ok"], False)

        # Separate processes made these decisions, so they come from the database file.
        log = {"actor_id": ADMINS[0]}
        for database in (people, vault_people):
            checked = policy(database, {"command": "validate_decision_log", **log})
            expect("decision log chain", checked["ok"], True)
            query = {"command": "query_decisions", "action": "evidence.ingest", "limit": 1000, **log}
            records = policy(database, query)["result"]
            for record in records:
                validate("policy-decision-log", record)
            expect("decisions logged", bool(records), True)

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
