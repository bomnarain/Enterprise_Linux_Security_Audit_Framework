"""스캐너 기본 인터페이스.

모든 점검 Scanner는 BaseScanner를 상속하고 check() → Result를 반환한다.
공통 유틸리티(명령 실행, 파일 읽기, 설정 파싱, 권한 검사)를 제공한다.

Read-Only 원칙: subprocess.run(shell=False)로 시스템 상태를 변경하지 않는다.
"""

from __future__ import annotations

import re
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from app.core.result import Result, Severity, Status


class BaseScanner(ABC):
    """모든 감사 Scanner의 추상 기본 클래스."""

    rule_id: str = ""

    def __init__(self, rule_config: dict[str, Any] | None = None) -> None:
        # YAML 룰 dict가 주입되면 title, severity, remediation 등을 자동 참조
        self._config = rule_config or {}

    @abstractmethod
    def check(self) -> Result:
        """점검을 실행하고 Result를 반환한다. 서브클래스에서 구현."""

    def get_remediation(self) -> str:
        """룰 YAML의 remediation 필드를 반환한다."""
        return self._config.get("remediation", "")

    def _build_result(
        self,
        *,
        status: Status,
        current_value: str = "",
        expected_value: str = "",
        evidence: str = "",
    ) -> Result:
        """룰 설정과 점검 결과를 조합하여 Result 객체를 생성한다."""
        severity_str = self._config.get("severity", "Medium")
        try:
            severity = Severity(severity_str)
        except ValueError:
            severity = Severity.MEDIUM

        return Result(
            rule_id=self.rule_id,
            title=self._config.get("title", self.rule_id),
            status=status,
            severity=severity,
            current_value=current_value,
            expected_value=expected_value,
            description=self._config.get("description", ""),
            remediation=self.get_remediation(),
            evidence=evidence,
            metadata=self._rule_metadata(),
        )

    def _rule_metadata(self) -> dict[str, Any]:
        """룰 YAML의 references, tags 등 부가 메타데이터를 추출한다."""
        meta: dict[str, Any] = {}
        if refs := self._config.get("references"):
            meta["references"] = refs
        if tags := self._config.get("tags"):
            meta["tags"] = tags
        return meta

    def _run_command(self, cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
        """시스템 명령을 실행한다 (Read-Only, shell=False)."""
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )

    def _read_file(self, path: str | Path) -> str:
        """파일 내용을 안전하게 읽는다 (인코딩 오류 시 replace)."""
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def _file_exists(self, path: str | Path) -> bool:
        """파일 존재 여부를 확인한다."""
        return Path(path).is_file()

    def _parse_config_value(self, content: str, key: str) -> str | None:
        """설정 파일에서 활성(비주석) 설정값을 추출한다.

        sshd_config 등에서 주석 처리된 줄(# PermitRootLogin yes)은 무시하고
        마지막 활성 설정값을 반환한다.
        """
        pattern = re.compile(
            rf"^\s*{re.escape(key)}\s+(.+?)\s*$",
            re.MULTILINE | re.IGNORECASE,
        )
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            match = pattern.match(line)
            if match:
                return match.group(1).strip().strip('"').strip("'")
        return None

    def _check_file_permission(
        self,
        path: str | Path,
        max_mode: int,
    ) -> tuple[Status, str]:
        """파일 권한이 허용 범위 이내인지 확인한다.

        Args:
            path: 대상 파일 경로
            max_mode: 허용 최대 권한 (8진수, 예: 0o400)

        Returns:
            (Status, 현재 권한 8진수 문자열)
        """
        file_path = Path(path)
        if not file_path.is_file():
            return Status.MANUAL, "File not found"

        actual_mode = file_path.stat().st_mode & 0o777
        mode_str = oct(actual_mode)
        if actual_mode > max_mode:
            return Status.FAIL, mode_str
        return Status.PASS, mode_str
