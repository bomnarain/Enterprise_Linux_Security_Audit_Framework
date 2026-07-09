"""Smoke tests for OS detection, rule layering, and expect evaluation."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.core.loader import RuleLoader
from app.core.result import Status
from app.util.os_detect import detect_os_family, detect_os_major_version, parse_os_release

gm = importlib.import_module("app.scanner.generic_command")
_evaluate_output = gm._evaluate_output


def test_os_detect() -> None:
    alma = parse_os_release('ID=almalinux\nID_LIKE="rhel fedora"\nVERSION_ID="9.3"\n')
    assert detect_os_family(alma) == "rocky"
    assert detect_os_major_version(alma) == "9"

    centos = parse_os_release('ID=centos\nID_LIKE="rhel fedora"\nVERSION_ID="7"\n')
    assert detect_os_family(centos) == "rhel"

    ubu = parse_os_release('ID=ubuntu\nID_LIKE=debian\nVERSION_ID="22.04"\n')
    assert detect_os_family(ubu) == "ubuntu"
    assert detect_os_major_version(ubu) == "22"
    print("  os_detect OK")


def test_rule_layering() -> None:
    loader = RuleLoader(ROOT / "rules")
    ubuntu = loader.load_rules_for_os("ubuntu", "")
    rhel = loader.load_rules_for_os("rhel", "")
    rhel9 = loader.load_rules_for_os("rhel", "9")

    u_ids = {r["id"] for r in ubuntu}
    r_ids = {r["id"] for r in rhel}

    assert "NET-002" in u_ids and "NET-001" not in u_ids
    assert "NET-001" in r_ids and "NET-002" not in r_ids

    auth8_u = next(r for r in ubuntu if r["id"] == "AUTH-008")
    auth8_r = next(r for r in rhel if r["id"] == "AUTH-008")
    assert "common-password" in auth8_u["command"]
    assert "system-auth" in auth8_r["command"]

    auth13 = next(r for r in rhel9 if r["id"] == "AUTH-013")
    assert "faillock.conf" in auth13["command"]

    print(f"  rule_layering OK (ubuntu={len(ubuntu)}, rhel={len(rhel)}, rhel9={len(rhel9)})")


def test_expect() -> None:
    s, _, _ = _evaluate_output("8", 0, {"expect": {"ge": 8}})
    assert s == Status.PASS
    s, _, _ = _evaluate_output("7", 0, {"expect": {"ge": 8}})
    assert s == Status.FAIL

    s, _, _ = _evaluate_output("45", 0, {"expect": {"all_of": [{"ge": 1}, {"le": 90}]}})
    assert s == Status.PASS
    s, _, _ = _evaluate_output("100", 0, {"expect": {"all_of": [{"ge": 1}, {"le": 90}]}})
    assert s == Status.FAIL

    s, _, _ = _evaluate_output(
        "inactive",
        0,
        {"expect": {"any_of": [{"contains": "active"}, {"equals": "inactive"}]}},
    )
    assert s == Status.PASS
    print("  expect evaluation OK")


if __name__ == "__main__":
    test_os_detect()
    test_rule_layering()
    test_expect()
    print("ALL TESTS PASSED")
