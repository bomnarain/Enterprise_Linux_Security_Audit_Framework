"""Markdown 리포트 생성기.

감사 결과를 사람이 읽기 쉬운 Markdown 형식으로 출력한다.
CI/CD 파이프라인이나 Git 이슈에 첨부하기에 적합하다.

구성:
  1. Summary — 호스트, OS, 프로파일, 점수
  2. Severity Breakdown — 실패 항목 심각도별 집계
  3. Failed Checks — 상세 조치 가이드 포함
  4. Passed Checks — 통과 항목 목록
"""

from __future__ import annotations

import logging
from pathlib import Path

from app.core.result import AuditReport, Result

logger = logging.getLogger(__name__)


class MarkdownReporter:
    """Markdown 형식 감사 리포트 생성."""

    def generate(self, report: AuditReport, output_path: Path) -> None:
        """Markdown 리포트를 디스크에 저장한다."""
        lines: list[str] = [
            "# Linux Security Audit Report",
            "",
            "## Summary",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| Hostname | {report.hostname} |",
            f"| OS | {report.os_version} |",
            f"| Profile | {report.profile} |",
            f"| Started | {report.started_at.isoformat()} |",
            f"| Finished | {report.finished_at.isoformat() if report.finished_at else 'N/A'} |",
            f"| Score | {report.score}% |",
            "",
            "### Severity Breakdown (Failures)",
            "",
        ]

        for severity, count in report.count_by_severity().items():
            lines.append(f"- **{severity}**: {count}")

        lines.extend(["", "## Failed Checks", ""])
        for result in report.failed_results():
            lines.extend(self._format_finding(result))

        lines.extend(["", "## Passed Checks", ""])
        for result in report.passed_results():
            lines.append(f"- [{result.rule_id}] {result.title}")

        output_path.write_text("\n".join(lines), encoding="utf-8")
        logger.info("Markdown report saved to %s", output_path)

    @staticmethod
    def _format_finding(result: Result) -> list[str]:
        """단일 실패 항목을 Markdown 섹션으로 포맷한다."""
        return [
            f"### [{result.rule_id}] {result.title}",
            "",
            f"- **Severity**: {result.severity.value}",
            f"- **Status**: {result.status.value}",
            f"- **Current**: `{result.current_value}`",
            f"- **Expected**: `{result.expected_value}`",
            "",
            "**Remediation:**",
            "",
            result.remediation,
            "",
        ]
