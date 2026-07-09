"""런타임 경로 해석 — dev 모드 / PyInstaller frozen 모드.

dev 모드:     프로젝트 루트 기준 (app/util/paths.py → parents[2])
frozen 모드:  바이너리 옆 디렉터리 (sys.executable.parent)

리소스 우선순위 (rules, profiles, template, config):
  1. 바이너리(또는 main.py) 옆 외부 디렉터리  ← 재빌드 없이 커스텀 가능
  2. PyInstaller _MEIPASS 내장 리소스

런타임 출력 (output, logs):
  항상 바이너리 옆에 생성 (쓰기 가능 경로)
"""

from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    """PyInstaller one-file 바이너리로 실행 중인지 확인."""
    return getattr(sys, "frozen", False) is True


def get_executable_dir() -> Path:
    """실행 파일(또는 main.py)이 위치한 디렉터리."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def get_bundle_dir() -> Path:
    """내장 리소스 디렉터리 (_MEIPASS 또는 프로젝트 루트)."""
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return get_executable_dir()


def resolve_resource_dir(name: str) -> Path:
    """읽기 전용 리소스 디렉터리 (rules, profiles)를 해석한다.

    외부 디렉터리가 존재하면 내장 리소스보다 우선한다.
    """
    external = get_executable_dir() / name
    if external.is_dir():
        return external

    bundled = get_bundle_dir() / name
    if bundled.is_dir():
        return bundled

    return external


def resolve_template_dir() -> Path:
    """Jinja2 HTML 템플릿 디렉터리를 해석한다."""
    external = get_executable_dir() / "template"
    if external.is_dir():
        return external

    bundled = get_bundle_dir() / "app" / "template"
    if bundled.is_dir():
        return bundled

    return bundled


def resolve_runtime_dir(name: str) -> Path:
    """쓰기 가능 런타임 디렉터리 (output, logs)를 생성하고 경로를 반환한다."""
    path = get_executable_dir() / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_config_path() -> Path | None:
    """config.yaml 경로를 해석한다. 외부 > 내장 순."""
    external = get_executable_dir() / "config.yaml"
    if external.is_file():
        return external

    bundled = get_bundle_dir() / "config.yaml"
    if bundled.is_file():
        return bundled

    return None
