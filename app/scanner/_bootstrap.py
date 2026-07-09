"""PyInstaller frozen 빌드용 Scanner eager import.

PyInstaller one-file 빌드는 동적 import를 추적하지 못하므로,
전용 Python Scanner 모듈을 여기서 명시적으로 import하여 번들에 포함시킨다.

main.py 또는 sec_audit.spec에서 이 모듈을 import하면 등록이 보장된다.
GenericCommandScanner는 rule_id="__generic__"이므로 Registry 자동 등록에서 제외된다.
"""

from app.scanner.account.root_remote_login import RootRemoteLoginScanner
from app.scanner.filesystem.shadow_permission import ShadowPermissionScanner
from app.scanner.generic_command import GenericCommandScanner
from app.scanner.kernel.ip_forward import IpForwardScanner
from app.scanner.network.ssh_protocol import SshProtocolScanner

__all__ = [
    "GenericCommandScanner",
    "IpForwardScanner",
    "RootRemoteLoginScanner",
    "ShadowPermissionScanner",
    "SshProtocolScanner",
]
