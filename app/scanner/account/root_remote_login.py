"""root 원격 로그인 제한 점검 Scanner (AUTH-001).

/etc/ssh/sshd_config의 PermitRootLogin 설정을 확인한다.
기대값: no (root SSH 직접 로그인 금지)

판정:
  - sshd_config 없음 → MANUAL
  - 설정 미존재 → MANUAL (배포판 기본값 적용 가능)
  - PermitRootLogin no → PASS
  - 그 외 → FAIL
"""

from __future__ import annotations

from app.core.result import Result, Status
from app.scanner.base import BaseScanner

SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"
EXPECTED_VALUE = "no"


class RootRemoteLoginScanner(BaseScanner):
    """sshd_config PermitRootLogin 점검."""

    rule_id = "AUTH-001"

    def check(self) -> Result:
        if not self._file_exists(SSHD_CONFIG_PATH):
            return self._build_result(
                status=Status.MANUAL,
                current_value="sshd_config not found",
                expected_value=EXPECTED_VALUE,
            )

        content = self._read_file(SSHD_CONFIG_PATH)
        # 주석 줄은 _parse_config_value에서 자동 제외
        value = self._parse_config_value(content, "PermitRootLogin")

        if value is None:
            return self._build_result(
                status=Status.MANUAL,
                current_value="Not configured (default may apply)",
                expected_value=EXPECTED_VALUE,
            )

        status = Status.PASS if value.lower() == EXPECTED_VALUE else Status.FAIL
        return self._build_result(
            status=status,
            current_value=value,
            expected_value=EXPECTED_VALUE,
        )
