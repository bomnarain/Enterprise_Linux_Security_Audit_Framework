"""로깅 설정 유틸리티.

감사 실행 로그를 파일(logs/audit.log)과 콘솔에 동시 출력한다.
main.py 진입 시 setup_logging()으로 초기화한다.
"""

from __future__ import annotations

import logging
from pathlib import Path


def setup_logging(log_dir: Path, level: int = logging.INFO) -> None:
    """애플리케이션 로깅을 파일 + 콘솔 핸들러로 구성한다.

    Args:
        log_dir: 로그 디렉터리 (resolve_runtime_dir("logs"))
        level:   루트 로거 레벨 (기본 INFO)
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "audit.log"

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # 파일 핸들러: 영구 보관용
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)

    # 콘솔 핸들러: 실행 중 실시간 피드백
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()  # 중복 핸들러 방지
    root.addHandler(file_handler)
    root.addHandler(console_handler)
