"""shadow 파일 권한 점검 Scanner (FILE-002).

/etc/shadow 파일 권한이 400 이하인지 확인한다.
비밀번호 해시가 포함된 민감 파일이므로 root만 읽을 수 있어야 한다.

판정:
  - 파일 없음 → MANUAL
  - 권한 > 400 → FAIL
  - 권한 <= 400 → PASS
"""

from __future__ import annotations

from app.core.result import Result, Status
from app.scanner.base import BaseScanner

SHADOW_PATH = "/etc/shadow"
MAX_MODE = 0o400  # r-------- (소유자 읽기 전용)


class ShadowPermissionScanner(BaseScanner):
    """/etc/shadow 파일 권한 점검."""

    rule_id = "FILE-002"

    def check(self) -> Result:
        status, mode_str = self._check_file_permission(SHADOW_PATH, MAX_MODE)
        expected = oct(MAX_MODE)
        return self._build_result(
            status=status,
            current_value=mode_str,
            expected_value=f"<={expected}",
        )
