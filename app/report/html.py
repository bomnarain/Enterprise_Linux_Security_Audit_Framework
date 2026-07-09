"""HTML 리포트 생성기.

Jinja2 템플릿(app/template/report.html.j2)을 사용하여
감사 결과를 시각적 HTML 리포트로 렌더링한다.

템플릿에 전달되는 주요 컨텍스트:
  - report: AuditReport 메타데이터
  - results / failed / passed: 전체·실패·통과 결과 목록
  - severity_counts / status_counts: 집계 통계
  - score: 준수율 (%)
"""

from __future__ import annotations

import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.core.result import AuditReport, Result, Status

logger = logging.getLogger(__name__)


class HtmlReporter:
    """Jinja2 기반 HTML 리포트 생성."""

    def __init__(self, template_dir: Path) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def generate(self, report: AuditReport, output_path: Path) -> None:
        """HTML 리포트를 디스크에 저장한다."""
        template = self._env.get_template("report.html.j2")
        html = template.render(
            report=report,
            results=report.results,
            failed=report.failed_results(),
            passed=report.passed_results(),
            severity_counts=report.count_by_severity(),
            status_counts=report.count_by_status(),
            score=report.score,
            Status=Status,   # 템플릿에서 enum 비교용
            Result=Result,
        )
        output_path.write_text(html, encoding="utf-8")
        logger.info("HTML report saved to %s", output_path)
