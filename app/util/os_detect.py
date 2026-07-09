"""OS family 및 버전 감지 유틸리티.

/etc/os-release를 파싱하여 룰 로딩에 사용할 OS 계열과 메이저 버전을 결정한다.

감지 우선순위:
  1. ID 필드 정확 매칭 (almalinux → rocky, centos → rhel)
  2. ID_LIKE 토큰 매칭 (fallback)
  3. 미감지 시 ubuntu 기본값

버전: VERSION_ID에서 메이저만 추출 (9.3 → 9, 22.04 → 22)
"""

from __future__ import annotations

import logging
import platform
from pathlib import Path

logger = logging.getLogger(__name__)

OS_RELEASE_PATH = "/etc/os-release"

SUPPORTED_FAMILIES = frozenset({"ubuntu", "debian", "rocky", "rhel"})

DEFAULT_FAMILY = "ubuntu"

# /etc/os-release ID → 룰 계열 매핑 (최우선)
ID_TO_FAMILY: dict[str, str] = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "rocky": "rocky",
    "almalinux": "rocky",   # AlmaLinux는 rocky 룰셋 사용
    "rhel": "rhel",
    "centos": "rhel",       # CentOS는 rhel 룰셋 사용
    "ol": "rhel",           # Oracle Linux
    "oracle": "rhel",
    "fedora": "rhel",
}

# ID_LIKE 토큰 → 룰 계열 (파생 배포판 fallback, 구체적인 순서)
LIKE_TO_FAMILY: tuple[tuple[str, str], ...] = (
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("rocky", "rocky"),
    ("rhel", "rhel"),
    ("centos", "rhel"),
    ("fedora", "rhel"),
)


def parse_os_release(content: str) -> dict[str, str]:
    """/etc/os-release 내용을 key=value dict로 파싱한다."""
    data: dict[str, str] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def _read_os_release() -> dict[str, str]:
    """/etc/os-release를 읽는다. 없으면 platform 헬퍼로 fallback."""
    path = Path(OS_RELEASE_PATH)
    if path.is_file():
        try:
            return parse_os_release(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            logger.warning("Failed to read %s: %s", OS_RELEASE_PATH, exc)

    if platform.system().lower() == "linux":
        try:
            return dict(platform.freedesktop_os_release())
        except (OSError, AttributeError):
            pass
    return {}


def _family_from_release(release: dict[str, str]) -> str | None:
    """release dict에서 OS family를 결정한다."""
    # 1순위: ID 정확 매칭
    distro_id = release.get("ID", "").strip().lower()
    if distro_id in ID_TO_FAMILY:
        return ID_TO_FAMILY[distro_id]

    # 2순위: ID_LIKE 토큰 매칭
    id_like = release.get("ID_LIKE", "").strip().lower()
    if id_like:
        tokens = set(id_like.split())
        for token, family in LIKE_TO_FAMILY:
            if token in tokens:
                return family
    return None


def detect_os_family(release: dict[str, str] | None = None) -> str:
    """OS family를 감지한다. CLI --os로 오버라이드 가능."""
    release = release if release is not None else _read_os_release()
    family = _family_from_release(release)
    if family:
        logger.debug("Detected OS family: %s (ID=%s)", family, release.get("ID"))
        return family

    logger.warning("Could not detect OS family, defaulting to '%s'", DEFAULT_FAMILY)
    return DEFAULT_FAMILY


def detect_os_major_version(release: dict[str, str] | None = None) -> str:
    """메이저 버전을 추출한다. rules/<family><major>/ 레이어 선택에 사용.

    예: VERSION_ID="9.3" → "9", VERSION_ID="22.04" → "22"
    """
    release = release if release is not None else _read_os_release()
    version_id = release.get("VERSION_ID", "").strip()
    if not version_id:
        return ""

    major = version_id.split(".", 1)[0]
    return major if major.isdigit() else ""
