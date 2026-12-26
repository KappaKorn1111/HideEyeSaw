#!/usr/bin/env python3
"""Deterministic virtual-target state-machine simulator for HideEyeSaw.

This harness validates device definitions and scenario descriptors, then runs a
real in-process state machine covering boot, health, update install/reject,
interrupted update, and rollback behavior.

QEMU/Renode binaries are checked explicitly when requested. Absence is reported
honestly; the deterministic simulator still exercises the update/boot contracts.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class DeviceState:
    device_id: str
    active_slot: str = "A"
    booted: bool = False
    health: str = "unknown"
    last_update: str = "none"
    last_reason: str | None = None
    history: list[str] = field(default_factory=list)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def check_emulators(require_qemu: bool, require_renode: bool) -> int:
    qemu = shutil.which("qemu-system-aarch64") or shutil.which("qemu-system-x86_64")
    renode = shutil.which("renode")
    print(f"+ emulator availability: qemu={qemu or 'NOT FOUND'} renode={renode or 'NOT FOUND'}")
    if require_qemu and not qemu:
        print("ERROR: QEMU is required for this check but is not installed", file=sys.stderr)
        return 1
    if require_renode and not renode:
        print("ERROR: Renode is required for this check but is not installed", file=sys.stderr)
        return 1
    return 0


def validate_descriptors() -> None:
    devices = list((ROOT / "virtual-hardware" / "device-definitions").glob("*.json"))
    scenarios = list((ROOT / "virtual-hardware" / "scenarios").glob("*.json"))
    qemu_conf = ROOT / "virtual-hardware" / "qemu" / "hes-devkit.conf.json"
    renode_repl = ROOT / "virtual-hardware" / "renode" / "hes-mcu.repl"
    if not devices:
        raise RuntimeError("no device definitions found")
    if not scenarios:
        raise RuntimeError("no scenarios found")
    if not qemu_conf.exists():
        raise RuntimeError("missing qemu config")
    if not renode_repl.exists():
        raise RuntimeError("missing renode platform")
    for path in devices + scenarios + [qemu_conf]:
        load_json(path)
    print(f"+ validated {len(devices)} device(s) and {len(scenarios)} scenario(s)")


def apply_package_validation(state: DeviceState, package: dict) -> bool:
    if not package.get("signed", False):
        state.last_update = "rejected"
        state.last_reason = "unsigned"
        state.history.append("reject:unsigned")
        return False
    if not package.get("hash_valid", False):
        state.last_update = "rejected"
        state.last_reason = "bad_hash"
        state.history.append("reject:bad_hash")
        return False
    if not package.get("hardware_compatible", False):
        state.last_update = "rejected"
        state.last_reason = "incompatible_hardware"
        state.history.append("reject:incompatible_hardware")
        return False
    if not package.get("rollback_ready", False):
        state.last_update = "rejected"
        state.last_reason = "rollback_not_ready"
        state.history.append("reject:rollback_not_ready")
        return False
    return True


def run_scenario(scenario: dict) -> DeviceState:
    state = DeviceState(device_id=scenario["device"])
    package = scenario.get("package", {})
    for step in scenario["steps"]:
        if step in {"power_on", "boot"}:
            state.booted = True
            state.health = "ok"
            state.history.append("boot:success")
        elif step == "secure_boot_verify":
            if not state.booted:
                raise RuntimeError("secure boot before power_on")
            state.history.append("secure_boot:ok")
        elif step == "health_report":
            state.health = "ok"
            state.history.append("health:ok")
        elif step == "validate_update":
            if not apply_package_validation(state, package):
                return state
            state.history.append("validate:ok")
        elif step == "install_update":
            if state.last_update == "rejected":
                return state
            state.active_slot = "B"
            state.last_update = "installed"
            state.history.append("install:slot-b")
        elif step == "verify":
            if state.last_update != "installed":
                raise RuntimeError("verify without install")
            state.health = "ok"
            state.history.append("verify:ok")
        elif step in {"interrupt", "health_fail"}:
            state.health = "degraded"
            state.history.append(f"{step}:degraded")
        elif step in {"recover", "rollback"}:
            state.active_slot = "A"
            state.last_update = "rolled_back"
            state.health = "ok"
            state.history.append("rollback:slot-a")
        else:
            raise RuntimeError(f"unknown step {step}")
    return state


def assert_expect(state: DeviceState, expect: dict) -> None:
    mapping = {
        "boot": ("success" if state.booted else "failure"),
        "health": state.health,
        "update": state.last_update,
        "active_slot": state.active_slot,
        "reason": state.last_reason,
    }
    for key, value in expect.items():
        actual = mapping.get(key)
        if actual != value:
            raise AssertionError(f"expected {key}={value}, got {actual}; history={state.history}")


def run_named_scenarios(names: list[str]) -> int:
    validate_descriptors()
    for name in names:
        path = ROOT / "virtual-hardware" / "scenarios" / f"{name}.json"
        print(f"+ running scenario {path.relative_to(ROOT)}")
        scenario = load_json(path)
        state = run_scenario(scenario)
        assert_expect(state, scenario["expect"])
        print(f"  OK history={state.history}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=["check", "boot", "update", "rollback", "all"],
        help="which virtual-hardware suite to run",
    )
    parser.add_argument(
        "--require-qemu",
        action="store_true",
        help="fail if QEMU binary is unavailable",
    )
    parser.add_argument(
        "--require-renode",
        action="store_true",
        help="fail if Renode binary is unavailable",
    )
    args = parser.parse_args()

    print(f"+ virtual-sim mode={args.mode}")
    if check_emulators(args.require_qemu, args.require_renode) != 0:
        return 1

    try:
        if args.mode == "check":
            validate_descriptors()
            # Availability probe is informational unless require flags are set.
            check_emulators(False, False)
            print("virtual-check OK (descriptor validation + emulator probe)")
            return 0
        if args.mode == "boot":
            return run_named_scenarios(["boot-success"])
        if args.mode == "update":
            return run_named_scenarios(
                [
                    "update-install",
                    "update-reject-unsigned",
                    "update-reject-bad-hash",
                    "update-reject-incompatible",
                    "interrupted-update",
                ]
            )
        if args.mode == "rollback":
            return run_named_scenarios(["rollback", "interrupted-update"])
        if args.mode == "all":
            return run_named_scenarios(
                [
                    "boot-success",
                    "update-install",
                    "update-reject-unsigned",
                    "update-reject-bad-hash",
                    "update-reject-incompatible",
                    "interrupted-update",
                    "rollback",
                ]
            )
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: virtual simulation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
