"""YAML 기반 범용 명령 Scanner.

전용 Python Scanner가 없는 룰(135개)은 이 클래스로 처리된다.
룰 YAML의 command + expect 필드만으로 자동 점검이 가능하다.

판정 흐름:
  1. manual: true → MANUAL 반환
  2. command 실행 (subprocess, shell=False)
  3. stdout+stderr를 expect 블록과 비교
  4. PASS / FAIL / ERROR / MANUAL 판정

expect 평가:
  - 단일 블록 내 여러 키 → AND 결합
  - all_of → 모든 하위 블록 AND
  - any_of → 하위 블록 중 하나 OR
  - gt/ge/lt/le → 출력에서 첫 숫자를 추출하여 비교
"""

from __future__ import annotations

import logging
import re
import shlex
from pathlib import Path
from typing import Any

from app.core.result import Result, Status
from app.scanner.base import BaseScanner

logger = logging.getLogger(__name__)


class GenericCommandScanner(BaseScanner):
    """YAML command/expect 기반 범용 점검 Scanner."""

    rule_id = "__generic__"  # Registry 등록 제외 (인스턴스마다 룰 id 동적 설정)

    def __init__(self, rule_config: dict[str, Any] | None = None) -> None:
        super().__init__(rule_config)
        if rule_config and "id" in rule_config:
            self.rule_id = str(rule_config["id"])

    def check(self) -> Result:
        """룰 YAML의 command를 실행하고 expect 기준으로 판정한다."""
        # 수동 점검 항목 (FIN-001 등)
        if self._config.get("manual"):
            return self._build_result(
                status=Status.MANUAL,
                current_value="Manual review required",
                expected_value=self._config.get("description", ""),
            )

        command = self._config.get("command")
        if not command:
            return self._build_result(
                status=Status.ERROR,
                current_value="No command defined in rule",
            )

        cmd = _parse_command(command)
        try:
            proc = self._run_command(cmd)
            output = (proc.stdout + proc.stderr).strip()
        except OSError as exc:
            logger.warning("Command failed for %s: %s", self._config.get("id"), exc)
            return self._build_result(
                status=Status.ERROR,
                current_value=str(exc),
            )

        status, current, expected = _evaluate_output(output, proc.returncode, self._config)
        return self._build_result(
            status=status,
            current_value=current,
            expected_value=expected,
            evidence=output[:500],
        )


def _parse_command(command: str | list[str]) -> list[str]:
    """command를 argv 리스트로 변환한다. shell=False 실행을 위해 필수."""
    if isinstance(command, list):
        return [str(c) for c in command]
    return shlex.split(command)


def _evaluate_output(
    output: str,
    returncode: int,
    config: dict[str, Any],
) -> tuple[Status, str, str]:
    """명령 출력을 expect 블록과 비교하여 판정한다."""
    expect = config.get("expect")
    if not isinstance(expect, dict) or not expect:
        return Status.MANUAL, output[:200], "manual review required"

    matched, description = _match(expect, output, returncode)
    status = Status.PASS if matched else Status.FAIL
    return status, output[:200], description


def _match(expect: dict[str, Any], output: str, returncode: int) -> tuple[bool, str]:
    """단일 expect 블록을 평가한다. 블록 내 모든 키는 AND로 결합."""
    results: list[bool] = []
    descriptions: list[str] = []

    for key, value in expect.items():
        ok, desc = _match_key(key, value, output, returncode)
        results.append(ok)
        descriptions.append(desc)

    if not results:
        return True, "no criteria"
    return all(results), " AND ".join(descriptions)


def _match_key(
    key: str,
    value: Any,
    output: str,
    returncode: int,
) -> tuple[bool, str]:
    """expect 키 하나를 평가한다."""
    # 복합 조건: all_of (AND), any_of (OR)
    if key == "all_of":
        subs = [_match(s, output, returncode) for s in value if isinstance(s, dict)]
        return all(ok for ok, _ in subs), "all_of(" + ", ".join(d for _, d in subs) + ")"

    if key == "any_of":
        subs = [_match(s, output, returncode) for s in value if isinstance(s, dict)]
        return any(ok for ok, _ in subs), "any_of(" + ", ".join(d for _, d in subs) + ")"

    if key == "exit_code":
        return returncode == int(value), f"exit_code=={value}"

    if key == "contains":
        return str(value) in output, f"contains '{value}'"

    if key == "not_contains":
        return str(value) not in output, f"not contains '{value}'"

    if key == "equals":
        return output.strip() == str(value).strip(), f"equals '{value}'"

    if key == "regex":
        return bool(re.search(str(value), output, re.MULTILINE)), f"regex '{value}'"

    if key == "file_exists":
        return Path(str(value)).is_file(), f"file exists: {value}"

    if key in ("gt", "ge", "lt", "le"):
        return _compare_number(key, value, output)

    logger.warning("Unknown expect key '%s'", key)
    return False, f"unknown expect '{key}'"


_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?")


def _compare_number(op: str, value: Any, output: str) -> tuple[bool, str]:
    """출력에서 첫 번째 숫자를 추출하여 임계값과 비교한다.

    예: PASS_MIN_LEN 출력 "8" + ge: 8 → PASS
        PASS_MAX_DAYS 출력 "45" + all_of [{ge:1},{le:90}] → PASS
    """
    match = _NUMBER_RE.search(output)
    try:
        threshold = float(value)
    except (TypeError, ValueError):
        return False, f"{op} {value!r} (invalid threshold)"

    if match is None:
        return False, f"{op} {value} (no number in output)"

    actual = float(match.group())
    ops = {
        "gt": actual > threshold,
        "ge": actual >= threshold,
        "lt": actual < threshold,
        "le": actual <= threshold,
    }
    return ops[op], f"value {op} {value}"
