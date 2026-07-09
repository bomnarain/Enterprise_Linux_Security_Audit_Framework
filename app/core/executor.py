"""병렬 스캐너 실행 엔진.

각 룰에 대해 적합한 Scanner 클래스를 결정하고 ThreadPoolExecutor로
동시에 check()를 실행한다. 결과는 rule_id 기준으로 정렬하여 반환한다.

Scanner 선택 우선순위:
  1. Registry에 등록된 Python Scanner (AUTH-001, SSH-003 등)
  2. GenericCommandScanner (command + expect가 있는 YAML 룰)
  3. GenericCommandScanner (manual: true인 수동 점검 룰)
  4. 스킵 (실행 방법 없음 → 경고 로그)
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any

from app.core.result import Result, Severity, Status
from app.scanner.generic_command import GenericCommandScanner

if TYPE_CHECKING:
    from app.core.registry import ScannerRegistry
    from app.scanner.base import BaseScanner

logger = logging.getLogger(__name__)


class ParallelExecutor:
    """ThreadPoolExecutor 기반 병렬 감사 실행기."""

    def __init__(self, max_workers: int = 4) -> None:
        self._max_workers = max_workers

    def execute(
        self,
        registry: ScannerRegistry,
        rules: list[dict[str, Any]],
    ) -> list[Result]:
        """모든 룰에 대해 Scanner를 실행하고 Result 목록을 수집한다.

        I/O 바운드 작업(subprocess, 파일 읽기)이므로 스레드 풀이 적합하다.
        개별 Scanner 예외는 ERROR Result로 변환하여 전체 파이프라인을 중단하지 않는다.
        """
        tasks: list[tuple[dict[str, Any], type[BaseScanner]]] = []

        for rule in rules:
            rule_id = rule.get("id", "")

            # 1순위: 전용 Python Scanner (Registry 등록)
            scanner_cls = registry.get(rule_id)
            if scanner_cls is None:
                # 2순위: YAML command/expect 또는 manual 룰
                if rule.get("manual") or "command" in rule:
                    scanner_cls = GenericCommandScanner
                    logger.debug("Using generic command scanner for rule: %s", rule_id)
                else:
                    logger.warning("No scanner registered for rule: %s", rule_id)
                    continue
            tasks.append((rule, scanner_cls))

        if not tasks:
            logger.warning("No scanners to execute")
            return []

        results: list[Result] = []
        with ThreadPoolExecutor(max_workers=self._max_workers) as pool:
            futures = {
                pool.submit(self._run_scanner, rule, scanner_cls): rule
                for rule, scanner_cls in tasks
            }
            # 완료 순서와 무관하게 수집 (최종 정렬은 rule_id 기준)
            for future in as_completed(futures):
                rule = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as exc:
                    logger.exception("Scanner failed for %s", rule.get("id"))
                    results.append(self._error_result(rule, str(exc)))

        results.sort(key=lambda r: r.rule_id)
        return results

    @staticmethod
    def _run_scanner(
        rule: dict[str, Any],
        scanner_cls: type[BaseScanner],
    ) -> Result:
        """단일 Scanner를 인스턴스화하고 check()를 호출한다."""
        scanner = scanner_cls(rule_config=rule)
        return scanner.check()

    @staticmethod
    def _error_result(rule: dict[str, Any], error_msg: str) -> Result:
        """Scanner 실행 중 예외 발생 시 ERROR 상태 Result를 생성한다."""
        return Result(
            rule_id=rule.get("id", "UNKNOWN"),
            title=rule.get("title", "Unknown"),
            status=Status.ERROR,
            severity=Severity.INFO,
            description=f"Scanner execution error: {error_msg}",
        )
