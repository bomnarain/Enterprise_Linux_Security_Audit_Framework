"""감사 결과 데이터 모델.

Status: 점검 판정 (PASS/FAIL/MANUAL/ERROR)
Severity: 취약점 위험도 (High/Medium/Low/Info)
Result:   단일 점검 항목 결과
AuditReport: 전체 감사 리포트 (집계·점수 산출)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Status(str, Enum):
    """점검 결과 상태."""

    PASS = "PASS"      # 기준 충족
    FAIL = "FAIL"      # 기준 미충족 (취약)
    MANUAL = "MANUAL"  # 자동 판정 불가, 담당자 검토 필요
    ERROR = "ERROR"    # 명령 실행 실패 등 기술적 오류


class Severity(str, Enum):
    """취약점 심각도 — FAIL 항목의 우선순위 판단에 사용."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass(frozen=True)
class Result:
    """단일 점검 항목의 결과.

    frozen=True: 감사 결과는 불변 — 리포트 생성 후 변경되지 않음.
  """

    rule_id: str
    title: str
    status: Status
    severity: Severity
    current_value: str = ""    # 현재 시스템 값
    expected_value: str = ""   # 기대 값 / 판정 기준
    description: str = ""        # 점검 목적 설명
    remediation: str = ""        # 조치 가이드
    evidence: str = ""         # 명령 출력 등 근거 (최대 500자)
    metadata: dict[str, Any] = field(default_factory=dict)  # references, tags


@dataclass
class AuditReport:
    """전체 감사 리포트 — Result 목록을 집계한다."""

    hostname: str
    os_version: str
    profile: str
    started_at: datetime
    finished_at: datetime | None = None
    results: list[Result] = field(default_factory=list)

    @property
    def score(self) -> float:
        """준수율(%) = PASS 수 / 전체 결과 수 × 100.

        MANUAL, ERROR도 분모에 포함된다.
        결과가 없으면 100%로 처리.
        """
        if not self.results:
            return 100.0
        passed = sum(1 for r in self.results if r.status == Status.PASS)
        return round((passed / len(self.results)) * 100, 1)

    def count_by_severity(self) -> dict[str, int]:
        """FAIL 결과만 심각도별로 집계 (리포트 대시보드용)."""
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for result in self.results:
            if result.status == Status.FAIL:
                counts[result.severity.value] += 1
        return counts

    def count_by_status(self) -> dict[str, int]:
        """전체 결과를 상태별로 집계."""
        counts: dict[str, int] = {s.value: 0 for s in Status}
        for result in self.results:
            counts[result.status.value] += 1
        return counts

    def passed_results(self) -> list[Result]:
        """PASS 판정 결과만 반환."""
        return [r for r in self.results if r.status == Status.PASS]

    def failed_results(self) -> list[Result]:
        """FAIL 판정 결과만 반환."""
        return [r for r in self.results if r.status == Status.FAIL]

    @classmethod
    def create(
        cls,
        hostname: str,
        os_version: str,
        profile: str,
    ) -> AuditReport:
        """감사 시작 시점의 리포트 객체를 생성한다."""
        return cls(
            hostname=hostname,
            os_version=os_version,
            profile=profile,
            started_at=datetime.now(timezone.utc),
        )

    def finalize(self) -> None:
        """감사 완료 시각을 기록한다."""
        self.finished_at = datetime.now(timezone.utc)
