"""Enterprise Linux Security Audit Framework — CLI 진입점.

실행 흐름:
  1. CLI 인자 파싱 (--profile, --os, --rule 등)
  2. config.yaml 로드 (선택)
  3. 로깅 초기화 + root 권한 경고
  4. AuditController 초기화 (스캐너 등록)
  5. 모드 분기:
     - --validate-rules  → 룰 YAML 스키마 검증 후 종료
     - --list-rules      → 실행 대상 룰 목록 출력 후 종료
     - 기본              → 전체 감사 파이프라인 실행 → 리포트 생성
"""

from __future__ import annotations

import argparse
import logging
import sys

import yaml

from app import __version__
from app.core.controller import AuditController
from app.util.logging_config import setup_logging
from app.util.os_detect import SUPPORTED_FAMILIES
from app.util.paths import is_frozen, resolve_config_path, resolve_runtime_dir
from app.util.privilege import warn_if_not_root

logger = logging.getLogger(__name__)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """CLI 인자를 파싱한다.

    주요 모드:
      - 감사 실행 (기본): --profile, --output, --os, --os-version, --rule
      - 룰 목록 조회:     --list-rules
      - 룰 스키마 검증:   --validate-rules
    """
    parser = argparse.ArgumentParser(
        prog="sec_audit",
        description=(
            "Enterprise Linux Security Audit Framework — "
            "single binary, no install, offline capable"
        ),
        epilog=(
            "Examples:\n"
            "  sudo ./sec_audit --profile enterprise\n"
            "  sudo ./sec_audit --profile webserver\n"
            "  sudo ./sec_audit --profile dbserver --output html json md\n"
            "  sudo ./sec_audit --profile webserver --os rocky"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--profile",
        default="webserver",
        help="Audit profile name (default: webserver)",
    )
    parser.add_argument(
        "--output",
        nargs="+",
        default=["html"],
        choices=["html", "md", "markdown", "json"],
        help="Output format(s)",
    )
    parser.add_argument(
        "--os",
        dest="os_family",
        default=None,
        choices=sorted(SUPPORTED_FAMILIES),
        help="Override OS family detection",
    )
    parser.add_argument(
        "--os-version",
        dest="os_version",
        default=None,
        help="Override OS major version (e.g. 9 for RHEL 9, 22 for Ubuntu 22.04)",
    )
    parser.add_argument(
        "--rule",
        dest="rules",
        nargs="+",
        default=None,
        metavar="ID",
        help="Run only the given rule ID(s), e.g. --rule AUTH-001 SSH-003",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List the rules that would run for the profile/OS, then exit",
    )
    parser.add_argument(
        "--validate-rules",
        action="store_true",
        help="Validate all rule files against the schema, then exit",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Parallel scanner workers (default: 4)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Report output directory (default: ./output next to binary)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"sec_audit {__version__}",
    )
    return parser.parse_args(argv)


def load_config() -> dict:
    """config.yaml을 로드한다.

    바이너리 옆 외부 config.yaml이 내장 리소스보다 우선한다.
    파일이 없거나 파싱 실패 시 빈 dict를 반환하여 기본값으로 동작한다.
    """
    config_path = resolve_config_path()
    if config_path is None:
        return {}

    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("Failed to load config %s: %s", config_path, exc)
        return {}


def main(argv: list[str] | None = None) -> int:
    """보안 감사 파이프라인을 실행하고 종료 코드를 반환한다.

    Returns:
        0: 정상 완료
        1: 프로파일 미발견, 룰 검증 실패 등 설정 오류
        2: 감사 실행 중 예외 발생
    """
    args = parse_args(argv)
    file_config = load_config()

    # 로깅: CLI --verbose > config.yaml log_dir > 기본값(logs/)
    log_level = logging.DEBUG if args.verbose else logging.INFO
    log_dir_name = file_config.get("log_dir", "logs")
    setup_logging(resolve_runtime_dir(log_dir_name), level=log_level)

    if is_frozen():
        logger.info("Running as standalone binary (offline mode)")
    warn_if_not_root()

    # CLI 인자가 config.yaml보다 우선
    config = {
        "max_workers": args.workers or file_config.get("max_workers", 4),
        "output_dir": args.output_dir or file_config.get("output_dir", "output"),
    }

    controller = AuditController(config)
    controller.initialize()  # 스캐너 자동 등록 + output 디렉터리 준비

    # --- 유틸리티 모드 (감사 실행 없이 종료) ---
    if args.validate_rules:
        return _run_validate(controller)

    if args.list_rules:
        return _run_list(controller, args)

    # --- 본 감사 실행 ---
    try:
        report = controller.run(
            profile=args.profile,
            output_formats=args.output,
            os_family=args.os_family,
            os_version=args.os_version,
            rule_filter=args.rules,
        )
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return 1
    except Exception:
        logger.exception("Audit failed")
        return 2

    logger.info(
        "Audit complete — score=%.1f%%, passed=%d, failed=%d, output=%s",
        report.score,
        len(report.passed_results()),
        len(report.failed_results()),
        controller.output_dir,
    )
    return 0


def _run_validate(controller: AuditController) -> int:
    """모든 룰 YAML 파일의 스키마를 검증한다.

    검증 항목: 필수 필드, severity, expect 키, 실행 방법 유무, 레이어 내 중복 ID.
    """
    errors, count = controller.validate_rules()
    if errors:
        logger.error("Rule validation FAILED — %d issue(s) in %d rule(s):", len(errors), count)
        for err in errors:
            logger.error("  - %s", err)
        return 1
    logger.info("Rule validation OK — %d rule(s) valid", count)
    return 0


def _run_list(controller: AuditController, args: argparse.Namespace) -> int:
    """프로파일/OS 조합에 대해 실제 실행될 룰 목록을 출력한다.

    감사를 실행하지 않으므로 빠르게 범위를 확인할 때 사용한다.
    """
    try:
        rules = controller.list_rules(
            profile=args.profile,
            os_family=args.os_family,
            os_version=args.os_version,
        )
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return 1

    logger.info("Profile '%s' — %d rule(s):", args.profile, len(rules))
    for rule in rules:
        # 실행 방식 판별: manual > command(auto) > Python Scanner
        mode = "manual" if rule.get("manual") else ("auto" if rule.get("command") else "scanner")
        logger.info(
            "  [%s] %-9s %-8s %s",
            rule.get("id", "?"),
            rule.get("severity", "?"),
            mode,
            rule.get("title", ""),
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
