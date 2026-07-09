"""룰 YAML 스키마 검증기.

--validate-rules CLI에서 사용한다.
룰 파일 로드 시 발생할 수 있는 오류를 사전에 탐지한다.

검증 항목:
  - 필수 필드 (id, title, module, severity)
  - severity 유효값 (High/Medium/Low/Info)
  - 실행 방법 존재 (Python Scanner / command / manual 중 하나)
  - expect 블록 키 유효성 (all_of/any_of 재귀 포함)
  - 동일 레이어 내 rule id 중복
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

# 허용되는 심각도 값
VALID_SEVERITIES = frozenset({"High", "Medium", "Low", "Info"})

# GenericCommandScanner가 지원하는 expect 키
VALID_EXPECT_KEYS = frozenset(
    {
        "exit_code",
        "contains",
        "not_contains",
        "equals",
        "regex",
        "file_exists",
        "gt",
        "ge",
        "lt",
        "le",
        "all_of",
        "any_of",
    }
)

REQUIRED_FIELDS = ("id", "title", "module", "severity")


def validate_rule(rule: dict[str, Any], registered_ids: frozenset[str]) -> list[str]:
    """단일 룰 dict를 검증하고 오류 메시지 목록을 반환한다."""
    errors: list[str] = []
    rule_id = rule.get("id", "<no id>")

    for field in REQUIRED_FIELDS:
        if not rule.get(field):
            errors.append(f"{rule_id}: missing required field '{field}'")

    severity = rule.get("severity")
    if severity and severity not in VALID_SEVERITIES:
        errors.append(
            f"{rule_id}: invalid severity '{severity}' "
            f"(expected one of {sorted(VALID_SEVERITIES)})"
        )

    # 실행 방법: 전용 Scanner OR command OR manual 중 하나 필수
    has_scanner = rule.get("id") in registered_ids
    has_command = bool(rule.get("command"))
    is_manual = bool(rule.get("manual"))
    if not (has_scanner or has_command or is_manual):
        errors.append(
            f"{rule_id}: no execution method — needs a registered scanner, "
            f"a 'command', or 'manual: true'"
        )

    errors.extend(_validate_expect(rule_id, rule.get("expect")))
    return errors


def _validate_expect(rule_id: str, expect: Any, depth: int = 0) -> list[str]:
    """expect 블록을 검증한다. all_of/any_of는 재귀적으로 하위 블록도 검사."""
    if expect is None:
        return []
    if not isinstance(expect, dict):
        return [f"{rule_id}: 'expect' must be a mapping"]

    errors: list[str] = []
    for key, value in expect.items():
        if key not in VALID_EXPECT_KEYS:
            errors.append(f"{rule_id}: unknown expect key '{key}'")
            continue
        if key in ("all_of", "any_of"):
            if not isinstance(value, list):
                errors.append(f"{rule_id}: '{key}' must be a list of expect blocks")
                continue
            if depth > 5:
                errors.append(f"{rule_id}: '{key}' nested too deeply")
                continue
            for sub in value:
                errors.extend(_validate_expect(rule_id, sub, depth + 1))
        elif key in ("gt", "ge", "lt", "le", "exit_code"):
            if not _is_number(value):
                errors.append(f"{rule_id}: expect '{key}' must be numeric, got {value!r}")
    return errors


def _is_number(value: Any) -> bool:
    """값이 숫자로 변환 가능한지 확인한다."""
    try:
        float(value)
    except (TypeError, ValueError):
        return False
    return True


def validate_rule_files(
    loaded_files: list[tuple[Path, dict[str, Any] | list[Any]]],
    registered_ids: frozenset[str],
) -> tuple[list[str], int]:
    """모든 룰 파일을 검증한다.

    Returns:
        (오류 메시지 목록, 검증된 룰 총 개수)

    Note:
        common/과 rhel/에 동일 id가 있는 것은 정상 오버라이드이므로
        같은 레이어(디렉터리) 내에서만 중복을 검사한다.
    """
    errors: list[str] = []
    seen: dict[tuple[str, str], Path] = {}
    count = 0

    for path, data in loaded_files:
        rules = data if isinstance(data, list) else [data]
        for item in rules:
            if not isinstance(item, dict):
                errors.append(f"{path}: rule entry is not a mapping")
                continue
            count += 1
            errors.extend(validate_rule(item, registered_ids))

            rule_id = item.get("id")
            if not rule_id:
                continue
            key = (path.parent.name, rule_id)
            if key in seen and seen[key] != path:
                errors.append(
                    f"{rule_id}: duplicate id within '{path.parent.name}/' "
                    f"({seen[key].name} and {path.name})"
                )
            else:
                seen.setdefault(key, path)

    return errors, count
