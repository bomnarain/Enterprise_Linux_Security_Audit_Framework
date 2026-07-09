"""권한(privilege) 확인 유틸리티.

일부 점검(/etc/shadow 읽기, sysctl 등)은 root 권한이 필요하다.
비 root 실행 시 일부 항목이 MANUAL 또는 불완전한 결과를 반환할 수 있다.
"""

from __future__ import annotations

import logging
import os
import sys

logger = logging.getLogger(__name__)


def is_root() -> bool:
    """프로세스가 root(euid=0) 권한으로 실행 중인지 확인한다 (Unix 전용)."""
    if not hasattr(os, "geteuid"):
        return False
    return os.geteuid() == 0


def warn_if_not_root() -> None:
    """Linux에서 root가 아닐 경우 경고 로그를 출력한다.

    Windows 개발 환경에서는 무시한다.
    """
    if sys.platform == "win32":
        return
    if not is_root():
        logger.warning(
            "Not running as root — some checks may return MANUAL or incomplete results. "
            "Run with: sudo ./sec_audit"
        )
