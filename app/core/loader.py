"""룰 및 설정 파일 로더.

룰 로딩 전략 (3단계 레이어 병합):
  1. rules/common/          — 모든 OS 공통 (139개)
  2. rules/<family>/        — OS 계열 오버라이드 (ubuntu, debian, rocky, rhel)
  3. rules/<family><major>/ — 버전 오버라이드 (rhel9, rocky9)

동일 rule id가 여러 레이어에 존재하면 **뒤쪽 레이어가 앞을 덮어씀**.
최종적으로 applies_to 필터로 대상 OS가 아닌 룰을 제외한다.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


class RuleLoader:
    """YAML/JSON 룰 정의 파일을 로드하고 OS별로 병합한다."""

    def __init__(self, rules_dir: Path) -> None:
        self._rules_dir = rules_dir

    def load_file(self, path: Path) -> dict[str, Any] | list[Any]:
        """단일 룰/설정 파일을 파싱한다.

        루트가 dict(단일 룰/프로파일) 또는 list(카테고리별 룰 묶음) 모두 지원.
        """
        suffix = path.suffix.lower()
        content = path.read_text(encoding="utf-8")

        if suffix in (".yaml", ".yml"):
            data = yaml.safe_load(content)
        elif suffix == ".json":
            data = json.loads(content)
        else:
            raise ValueError(f"Unsupported file format: {path}")

        if not isinstance(data, (dict, list)):
            raise ValueError(f"Expected dict or list at root of {path}")

        return data

    def resource_layers(self, os_family: str, os_version: str = "") -> list[str]:
        """룰 디렉터리 이름을 오버라이드 우선순위 순으로 반환한다.

        예: os_family=rhel, os_version=9 → ["common", "rhel", "rhel9"]
        """
        layers = ["common", os_family]
        if os_version:
            layers.append(f"{os_family}{os_version}")
        return layers

    def load_rules_for_os(
        self,
        os_family: str,
        os_version: str = "",
    ) -> list[dict[str, Any]]:
        """3단계 레이어를 병합하여 대상 OS에 적용 가능한 룰 목록을 반환한다.

        처리 순서:
          1. 각 레이어 디렉터리에서 룰 파일 로드
          2. rule id 기준으로 뒤쪽 레이어가 앞을 덮어씀 (dict merge)
          3. applies_to 필터로 대상 OS가 아닌 룰 제외
          4. id 기준 정렬
        """
        rule_map: dict[str, dict[str, Any]] = {}

        for layer in self.resource_layers(os_family, os_version):
            for rule in self._load_rules_from_dir(self._rules_dir / layer):
                rule_id = rule.get("id", "")
                if not rule_id:
                    logger.warning("Skipping rule without id in layer '%s'", layer)
                    continue
                rule_map[rule_id] = rule  # 동일 id면 현재 레이어가 우선

        # applies_to: 계열 전용 룰 필터 (예: NET-001은 rhel/rocky만)
        applicable = [
            rule
            for rule in rule_map.values()
            if rule_applies(rule, os_family, os_version)
        ]
        return sorted(applicable, key=lambda r: r.get("id", ""))

    def _load_rules_from_dir(self, directory: Path) -> list[dict[str, Any]]:
        """디렉터리 내 모든 룰 파일을 로드한다. 디렉터리가 없으면 빈 목록."""
        if not directory.is_dir():
            return []

        rules: list[dict[str, Any]] = []
        for pattern in ("*.yaml", "*.yml", "*.json"):
            for rule_file in sorted(directory.glob(pattern)):
                try:
                    rule_data = self.load_file(rule_file)
                except (OSError, ValueError, yaml.YAMLError, json.JSONDecodeError) as exc:
                    logger.error("Failed to load rule %s: %s", rule_file, exc)
                    continue

                # 파일 루트가 list면 카테고리 묶음 (auth.yaml = AUTH-001~015)
                if isinstance(rule_data, list):
                    rules.extend(item for item in rule_data if isinstance(item, dict))
                elif isinstance(rule_data, dict):
                    rules.append(rule_data)

        return rules

    def load_all_rule_files(self) -> list[tuple[Path, dict[str, Any] | list[Any]]]:
        """rules/ 하위 모든 룰 파일을 재귀 로드한다 (--validate-rules 용)."""
        loaded: list[tuple[Path, dict[str, Any] | list[Any]]] = []
        if not self._rules_dir.is_dir():
            return loaded

        for rule_file in sorted(self._rules_dir.rglob("*")):
            if rule_file.suffix.lower() not in (".yaml", ".yml", ".json"):
                continue
            try:
                loaded.append((rule_file, self.load_file(rule_file)))
            except (OSError, ValueError, yaml.YAMLError, json.JSONDecodeError) as exc:
                logger.error("Failed to load rule %s: %s", rule_file, exc)
        return loaded

    def load_profile(self, profile_path: Path) -> dict[str, Any]:
        """프로파일 YAML을 로드한다. 루트는 반드시 dict(mapping)이어야 한다."""
        data = self.load_file(profile_path)
        if not isinstance(data, dict):
            raise ValueError(f"Profile must be a mapping: {profile_path}")
        return data


def rule_applies(rule: dict[str, Any], os_family: str, os_version: str = "") -> bool:
    """룰의 applies_to 제약이 대상 OS와 일치하는지 판별한다.

    applies_to 미설정 → 모든 OS에 적용.
    applies_to 설정   → 토큰과 OS family 또는 family+version이 교집합이면 적용.

    예:
      applies_to: [rhel, rocky]  → rhel, rocky 계열에서만 실행
      applies_to: [rhel9]       → rhel + version 9에서만 실행
    """
    constraint = rule.get("applies_to")
    if not constraint:
        return True

    if isinstance(constraint, str):
        tokens = {t.strip().lower() for t in constraint.split(",") if t.strip()}
    elif isinstance(constraint, (list, tuple, set)):
        tokens = {str(t).strip().lower() for t in constraint if str(t).strip()}
    else:
        return True

    if not tokens:
        return True

    # 매칭 후보: "ubuntu", "rhel9" 등
    candidates = {os_family}
    if os_version:
        candidates.add(f"{os_family}{os_version}")
    return bool(tokens & candidates)
