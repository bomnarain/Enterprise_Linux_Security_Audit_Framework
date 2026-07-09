"""스캐너 레지스트리 — 동적 모듈 탐색 및 등록.

app.scanner 패키지 트리를 순회하며 BaseScanner 서브클래스를 자동 등록한다.
PyInstaller frozen 빌드에서는 pkgutil이 동적 import를 놓칠 수 있으므로
_bootstrap.py에서 eager import를 수행한다.

등록 조건:
  - BaseScanner 서브클래스
  - rule_id가 비어있지 않음
  - rule_id가 "__"로 시작하지 않음 (GenericCommandScanner 제외)
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.scanner.base import BaseScanner

logger = logging.getLogger(__name__)


class ScannerRegistry:
    """rule_id → Scanner 클래스 매핑을 관리한다."""

    def __init__(self) -> None:
        self._scanners: dict[str, type[BaseScanner]] = {}

    def register(self, scanner_cls: type[BaseScanner]) -> None:
        """Scanner 클래스를 rule_id 키로 등록한다."""
        rule_id = scanner_cls.rule_id
        if rule_id in self._scanners:
            logger.warning("Overwriting scanner for rule: %s", rule_id)
        self._scanners[rule_id] = scanner_cls
        logger.debug("Registered scanner: %s -> %s", rule_id, scanner_cls.__name__)

    def get(self, rule_id: str) -> type[BaseScanner] | None:
        """rule_id에 해당하는 Scanner 클래스를 반환한다. 없으면 None."""
        return self._scanners.get(rule_id)

    def all_rule_ids(self) -> frozenset[str]:
        """전용 Python Scanner가 담당하는 rule_id 집합 (--validate-rules 용)."""
        return frozenset(self._scanners)

    def discover(self, package_name: str = "app.scanner") -> None:
        """scanner 패키지 트리를 순회하며 Scanner 클래스를 자동 등록한다."""
        # PyInstaller one-file 빌드: 동적 import 누락 방지용 eager load
        import app.scanner._bootstrap  # noqa: F401

        package = importlib.import_module(package_name)

        for _importer, mod_name, is_pkg in pkgutil.walk_packages(
            package.__path__,
            prefix=f"{package_name}.",
        ):
            if is_pkg:
                continue
            # base.py, _bootstrap.py는 Scanner가 아님
            if mod_name.endswith(".base") or mod_name.endswith("._bootstrap"):
                continue

            try:
                module = importlib.import_module(mod_name)
            except ImportError as exc:
                logger.error("Failed to import %s: %s", mod_name, exc)
                continue

            # 모듈 내 모든 클래스 속성을 검사하여 Scanner 서브클래스 등록
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    isinstance(attr, type)
                    and attr.__name__ != "BaseScanner"
                    and _is_scanner_subclass(attr)
                    and _has_concrete_rule_id(attr)
                ):
                    self.register(attr)


def _is_scanner_subclass(cls: type) -> bool:
    """BaseScanner 서브클래스인지 확인 (순환 import 방지를 위해 지연 import)."""
    from app.scanner.base import BaseScanner

    return issubclass(cls, BaseScanner) and cls is not BaseScanner


def _has_concrete_rule_id(cls: type) -> bool:
    """실제 rule_id가 바인딩된 Scanner만 등록 (__generic__ 등 추상 ID 제외)."""
    rule_id = getattr(cls, "rule_id", "")
    return bool(rule_id) and not rule_id.startswith("__")
