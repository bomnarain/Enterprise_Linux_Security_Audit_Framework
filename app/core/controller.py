"""핵심 감사 컨트롤러 — 파이프라인 오케스트레이션.

전체 파이프라인:
  initialize()  → 스캐너 Registry에 Python Scanner 등록
  run()         → OS 감지 → 룰 로드 → 프로파일 필터 → 병렬 실행 → 리포트 생성
  list_rules()  → run()과 동일한 룰 로딩·필터링, 실행은 생략
  validate_rules() → 전체 룰 YAML 스키마 검증
"""

from __future__ import annotations

import logging
import platform
import socket
from pathlib import Path
from typing import Any

from app.core.executor import ParallelExecutor
from app.core.loader import RuleLoader
from app.core.profile import ProfileManager
from app.core.registry import ScannerRegistry
from app.core.result import AuditReport
from app.core.validator import validate_rule_files
from app.report.html import HtmlReporter
from app.report.json_report import JsonReporter
from app.report.markdown import MarkdownReporter
from app.util.os_detect import detect_os_family, detect_os_major_version
from app.util.paths import (
    resolve_resource_dir,
    resolve_runtime_dir,
    resolve_template_dir,
)

logger = logging.getLogger(__name__)


class AuditController:
    """감사 파이프라인의 중앙 오케스트레이터.

    모든 하위 컴포넌트(Loader, Profile, Registry, Executor, Reporter)를
    조립하고 실행 순서를 제어한다.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = config or {}

        # 경로 해석: 바이너리 옆 외부 디렉터리 > PyInstaller 내장 리소스
        rules_dir = resolve_resource_dir("rules")
        profiles_dir = resolve_resource_dir("profiles")
        template_dir = resolve_template_dir()
        output_name = self._config.get("output_dir", "output")
        self._output_dir = resolve_runtime_dir(output_name)

        self._rule_loader = RuleLoader(rules_dir)
        self._profile_manager = ProfileManager(profiles_dir, self._rule_loader)
        self._registry = ScannerRegistry()
        self._executor = ParallelExecutor(
            max_workers=self._config.get("max_workers", 4),
        )

        self._html_reporter = HtmlReporter(template_dir)
        self._md_reporter = MarkdownReporter()
        self._json_reporter = JsonReporter()

        logger.debug("rules=%s profiles=%s template=%s", rules_dir, profiles_dir, template_dir)

    def initialize(self) -> None:
        """스캐너를 자동 탐색·등록하고 출력 디렉터리를 준비한다.

        pkgutil.walk_packages로 app.scanner.* 하위 모듈을 순회하며
        BaseScanner 서브클래스를 Registry에 등록한다.
        """
        self._registry.discover()
        self._output_dir.mkdir(parents=True, exist_ok=True)
        logger.info("Initialized audit framework")

    def run(
        self,
        profile: str,
        output_formats: list[str] | None = None,
        os_family: str | None = None,
        os_version: str | None = None,
        rule_filter: list[str] | None = None,
    ) -> AuditReport:
        """전체 감사 파이프라인을 실행한다.

        Args:
            profile: 프로파일 이름 (webserver, enterprise 등)
            output_formats: 리포트 출력 형식 목록 (html, md, json)
            os_family: OS 계열 강제 지정 (None이면 /etc/os-release 자동 감지)
            os_version: 메이저 버전 강제 지정 (None이면 VERSION_ID에서 추출)
            rule_filter: 지정 시 해당 ID만 실행 (--rule 옵션)
        """
        output_formats = output_formats or ["html"]

        # 1) OS 감지 — CLI 오버라이드 > 자동 감지
        detected_os = os_family or detect_os_family()
        detected_version = (
            os_version if os_version is not None else detect_os_major_version()
        )

        report = AuditReport.create(
            hostname=socket.gethostname(),
            os_version=platform.platform(),
            profile=profile,
        )

        logger.info(
            "Starting audit — profile=%s, os=%s%s",
            profile,
            detected_os,
            f" {detected_version}" if detected_version else "",
        )

        # 2) 룰 로드: common → OS 계열 → OS 버전 레이어 병합 + applies_to 필터
        # 3) 프로파일 필터: modules / include_rules / exclude_rules
        rules = self._profile_manager.resolve_rules(
            profile, detected_os, detected_version
        )

        # 4) --rule 필터: 디버깅·단일 항목 점검용
        if rule_filter:
            wanted = set(rule_filter)
            rules = [r for r in rules if r.get("id") in wanted]
            logger.info("Rule filter applied — %d rule(s) selected", len(rules))

        # 5) 병렬 스캐너 실행 → Result 목록 수집
        results = self._executor.execute(self._registry, rules)
        report.results = results
        report.finalize()

        # 6) 요청된 형식으로 리포트 생성
        self._generate_reports(report, output_formats)
        return report

    def list_rules(
        self,
        profile: str,
        os_family: str | None = None,
        os_version: str | None = None,
    ) -> list[dict[str, Any]]:
        """실행 없이 프로파일/OS에 적용될 룰 목록만 반환한다."""
        detected_os = os_family or detect_os_family()
        detected_version = (
            os_version if os_version is not None else detect_os_major_version()
        )
        return self._profile_manager.resolve_rules(
            profile, detected_os, detected_version
        )

    def validate_rules(self) -> tuple[list[str], int]:
        """rules/ 하위 모든 YAML 파일의 스키마를 검증한다.

        Returns:
            (오류 메시지 목록, 검증된 룰 총 개수)
        """
        loaded = self._rule_loader.load_all_rule_files()
        registered_ids = frozenset(self._registry.all_rule_ids())
        return validate_rule_files(loaded, registered_ids)

    @property
    def output_dir(self) -> Path:
        """리포트 출력 디렉터리 경로."""
        return self._output_dir

    def _generate_reports(
        self,
        report: AuditReport,
        formats: list[str],
    ) -> None:
        """요청된 형식별로 리포트 파일을 생성한다."""
        reporters = {
            "html": self._html_reporter,
            "md": self._md_reporter,
            "markdown": self._md_reporter,
            "json": self._json_reporter,
        }

        for fmt in formats:
            reporter = reporters.get(fmt)
            if reporter is None:
                logger.warning("Unknown output format: %s", fmt)
                continue

            output_path = self._output_dir / f"audit_report.{fmt}"
            if fmt == "markdown":
                output_path = self._output_dir / "audit_report.md"

            reporter.generate(report, output_path)
            logger.info("Report written: %s", output_path)
