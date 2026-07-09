"""SSH 프로토콜 버전 점검 Scanner (SSH-003).

/etc/ssh/sshd_config의 Protocol 설정을 확인한다.
기대값: 2 (SSH v1 사용 금지)

판정:
  - sshd_config 없음 → MANUAL
  - 설정 미존재 → PASS (OpenSSH 기본값 2)
  - Protocol 2 → PASS
  - 그 외 → FAIL
"""

from __future__ import annotations

from app.core.result import Result, Status
from app.scanner.base import BaseScanner

SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"
EXPECTED_VALUE = "2"


class SshProtocolScanner(BaseScanner):
    """sshd_config Protocol 버전 점검."""

    rule_id = "SSH-003"

    def check(self) -> Result:
        if not self._file_exists(SSHD_CONFIG_PATH):
            return self._build_result(
                status=Status.MANUAL,
                current_value="sshd_config not found",
                expected_value=EXPECTED_VALUE,
            )

        content = self._read_file(SSHD_CONFIG_PATH)
        value = self._parse_config_value(content, "Protocol")

        if value is None:
            # OpenSSH 7.x+ 는 Protocol 미설정 시 기본 2
            return self._build_result(
                status=Status.PASS,
                current_value="Not set (defaults to 2)",
                expected_value=EXPECTED_VALUE,
            )

        status = Status.PASS if value == EXPECTED_VALUE else Status.FAIL
        return self._build_result(
            status=status,
            current_value=value,
            expected_value=EXPECTED_VALUE,
        )
