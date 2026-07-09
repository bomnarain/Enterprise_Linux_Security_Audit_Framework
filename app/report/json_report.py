"""JSON 리포트 생성기.

감사 결과를 기계 가독 가능한 JSON으로 출력한다.
SIEM, 티켓 시스템, API 연동 등 자동화 파이프라인에서 활용한다.

출력 구조:
  - 메타: hostname, os_version, profile, started_at, finished_at, score
  - 집계: severity_counts, status_counts
  - results: Result dataclass 배열 (asdict 직렬화)
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path

from app.core.result import AuditReport

logger = logging.getLogger(__name__)


class JsonReporter:
    """JSON 형식 감사 리포트 생성."""

    def generate(self, report: AuditReport, output_path: Path) -> None:
        """JSON 리포트를 디스크에 저장한다."""
        data = {
            "hostname": report.hostname,
            "os_version": report.os_version,
            "profile": report.profile,
            "started_at": report.started_at.isoformat(),
            "finished_at": report.finished_at.isoformat() if report.finished_at else None,
            "score": report.score,
            "severity_counts": report.count_by_severity(),
            "status_counts": report.count_by_status(),
            "results": [asdict(r) for r in report.results],
        }

        output_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        logger.info("JSON report saved to %s", output_path)
