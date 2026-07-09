"""IP 포워딩 커널 파라미터 점검 Scanner (SYS-002).

net.ipv4.ip_forward sysctl 값을 확인한다.
라우터/게이트웨이가 아닌 일반 서버에서는 0(비활성)이어야 한다.

판정:
  - sysctl 실행 실패 → ERROR
  - 값 == 0 → PASS
  - 값 != 0 → FAIL (IP 포워딩 활성화됨)
"""

from __future__ import annotations

import logging
import subprocess

from app.core.result import Result, Status
from app.scanner.base import BaseScanner

logger = logging.getLogger(__name__)

SYSCTL_KEY = "net.ipv4.ip_forward"
EXPECTED_VALUE = "0"


class IpForwardScanner(BaseScanner):
    """net.ipv4.ip_forward sysctl 점검."""

    rule_id = "SYS-002"

    def check(self) -> Result:
        try:
            result = self._run_command(["sysctl", "-n", SYSCTL_KEY])
            value = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("Failed to read sysctl %s: %s", SYSCTL_KEY, exc)
            return self._build_result(
                status=Status.ERROR,
                current_value=str(exc),
                expected_value=EXPECTED_VALUE,
            )

        status = Status.PASS if value == EXPECTED_VALUE else Status.FAIL
        return self._build_result(
            status=status,
            current_value=value,
            expected_value=EXPECTED_VALUE,
        )
