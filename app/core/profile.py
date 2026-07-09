"""프로파일 매니저 — 서버 역할별 룰셋 필터링.

프로파일(profiles/*.yml)은 서버 역할(webserver, dbserver 등)에 따라
실행할 점검 모듈을 지정한다. RuleLoader가 OS별 룰을 로드한 뒤
프로파일 조건으로 2차 필터링한다.

필터 우선순위:
  1. include_rules — 지정 시 해당 ID만 실행 (화이트리스트)
  2. exclude_rules — 지정 ID 제외 (블랙리스트)
  3. modules       — 해당 모듈의 룰만 실행
  4. (없음)        — 전체 룰 실행
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from app.core.loader import RuleLoader

logger = logging.getLogger(__name__)


class ProfileManager:
    """프로파일 기반 룰 선택 및 필터링."""

    def __init__(self, profiles_dir: Path, rule_loader: RuleLoader) -> None:
        self._profiles_dir = profiles_dir
        self._rule_loader = rule_loader

    def load(self, profile_name: str) -> dict[str, Any]:
        """프로파일 이름으로 YAML을 로드한다 (.yml, .yaml, .json 순 탐색)."""
        for ext in (".yml", ".yaml", ".json"):
            path = self._profiles_dir / f"{profile_name}{ext}"
            if path.is_file():
                return self._rule_loader.load_profile(path)

        raise FileNotFoundError(f"Profile not found: {profile_name}")

    def resolve_rules(
        self,
        profile_name: str,
        os_family: str,
        os_version: str = "",
    ) -> list[dict[str, Any]]:
        """프로파일 + OS 조합에 적용될 최종 룰 목록을 반환한다.

        1단계: RuleLoader — common + OS/버전 레이어 병합 + applies_to
        2단계: ProfileManager — modules / include / exclude 필터
        """
        profile = self.load(profile_name)
        all_rules = self._rule_loader.load_rules_for_os(os_family, os_version)

        include_ids: set[str] = set(profile.get("include_rules", []))
        exclude_ids: set[str] = set(profile.get("exclude_rules", []))
        include_modules: set[str] = set(profile.get("modules", []))

        filtered: list[dict[str, Any]] = []
        for rule in all_rules:
            rule_id = rule.get("id", "")
            module = rule.get("module", "")

            if include_ids and rule_id not in include_ids:
                continue
            if rule_id in exclude_ids:
                continue
            if include_modules and module not in include_modules:
                continue

            filtered.append(rule)

        logger.info(
            "Profile '%s' resolved %d rules for OS '%s%s'",
            profile_name,
            len(filtered),
            os_family,
            f" {os_version}" if os_version else "",
        )
        return filtered
