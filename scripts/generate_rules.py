#!/usr/bin/env python3
"""Generate rules/common/*.yaml from 취약점정리.md checklist."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
COMMON_DIR = ROOT / "rules" / "common"

REF_ALL = {"cis": True, "kisa": True, "financial": True}
REF_STD = {"cis": True, "kisa": True, "financial": False}


def _rule(
    rule_id: str,
    title: str,
    module: str,
    severity: str,
    description: str,
    remediation: str,
    *,
    command: str | None = None,
    expect: dict[str, Any] | None = None,
    manual: bool = False,
    references: dict[str, bool] | None = None,
    applies_to: list[str] | None = None,
) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "title": title,
        "module": module,
        "severity": severity,
        "description": description,
        "remediation": remediation.strip(),
        "references": references or REF_STD,
    }
    if applies_to:
        rule["applies_to"] = applies_to
    if manual:
        rule["manual"] = True
    if command:
        rule["command"] = command
    if expect:
        rule["expect"] = expect
    return rule


def auth_rules() -> list[dict[str, Any]]:
    return [
        _rule(
            "AUTH-001",
            "root 원격 로그인 금지",
            "account",
            "High",
            "root 계정의 SSH 원격 접속을 제한해야 합니다.",
            "sshd_config에서 PermitRootLogin no 설정 후 sshd 재시작",
            references=REF_ALL,
        ),
        _rule(
            "AUTH-002",
            "root 비밀번호 정책",
            "account",
            "High",
            "root 계정 비밀번호 정책이 강화되어야 합니다.",
            "login.defs 및 PAM pwquality 설정 검토",
            command="grep -E '^PASS_MIN_LEN|^PASS_MAX_DAYS' /etc/login.defs 2>/dev/null",
            expect={"regex": "PASS_MIN_LEN"},
        ),
        _rule(
            "AUTH-003",
            "UID 0 계정 확인",
            "account",
            "High",
            "UID 0은 root 계정만 존재해야 합니다.",
            "불필요한 UID 0 계정 제거",
            command="awk -F: '($3==0){print $1}' /etc/passwd | wc -l",
            expect={"equals": "1"},
            references=REF_ALL,
        ),
        _rule(
            "AUTH-004",
            "불필요 계정 삭제",
            "account",
            "Medium",
            "불필요한 시스템 계정을 제거해야 합니다.",
            "미사용 계정 식별 후 userdel 또는 계정 잠금",
            manual=True,
        ),
        _rule(
            "AUTH-005",
            "휴면계정 잠금",
            "account",
            "Medium",
            "장기 미사용 계정을 잠금 처리해야 합니다.",
            "lastlog/chage 기반 휴면 계정 잠금 정책 적용",
            manual=True,
            references=REF_ALL,
        ),
        _rule(
            "AUTH-006",
            "shell 없는 계정 확인",
            "account",
            "Low",
            "로그인 불가 계정은 /sbin/nologin 또는 /bin/false 셸을 사용해야 합니다.",
            "불필요한 로그인 가능 계정에 nologin 셸 적용",
            command=(
                "awk -F: '($3>=1000 && $7!~/nologin|false/){print $1}' "
                "/etc/passwd | wc -l"
            ),
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "AUTH-007",
            "패스워드 최소길이",
            "account",
            "High",
            "패스워드 최소 길이는 8자 이상이어야 합니다.",
            "/etc/login.defs PASS_MIN_LEN 8 이상 설정",
            command="grep -E '^PASS_MIN_LEN' /etc/login.defs | awk '{print $2}'",
            expect={"ge": 8},
            references=REF_ALL,
        ),
        _rule(
            "AUTH-008",
            "패스워드 복잡도",
            "account",
            "High",
            "패스워드 복잡도 정책(PAM pwquality)이 적용되어야 합니다.",
            "/etc/pam.d/system-auth 또는 common-password에 pam_pwquality 설정",
            command="grep -r pwquality /etc/pam.d/ 2>/dev/null | head -1",
            expect={"regex": "pam_pwquality|pam_cracklib"},
            references=REF_ALL,
        ),
        _rule(
            "AUTH-009",
            "Password History",
            "account",
            "Medium",
            "이전 패스워드 재사용을 제한해야 합니다.",
            "PAM remember 옵션 설정 (remember=5 이상)",
            command="grep -r remember /etc/pam.d/ 2>/dev/null | head -1",
            expect={"regex": "remember"},
        ),
        _rule(
            "AUTH-010",
            "Password Max Days",
            "account",
            "Medium",
            "패스워드 최대 사용 기간을 설정해야 합니다.",
            "/etc/login.defs PASS_MAX_DAYS 90 이하 설정",
            command="grep -E '^PASS_MAX_DAYS' /etc/login.defs | awk '{print $2}'",
            expect={"all_of": [{"ge": 1}, {"le": 90}]},
            references=REF_ALL,
        ),
        _rule(
            "AUTH-011",
            "Password Min Days",
            "account",
            "Low",
            "패스워드 최소 사용 기간을 설정해야 합니다.",
            "/etc/login.defs PASS_MIN_DAYS 1 이상 설정",
            command="grep -E '^PASS_MIN_DAYS' /etc/login.defs | awk '{print $2}'",
            expect={"ge": 1},
        ),
        _rule(
            "AUTH-012",
            "Password Warning",
            "account",
            "Low",
            "패스워드 만료 경고 기간을 설정해야 합니다.",
            "/etc/login.defs PASS_WARN_AGE 7 이상 설정",
            command="grep -E '^PASS_WARN_AGE' /etc/login.defs | awk '{print $2}'",
            expect={"ge": 7},
        ),
        _rule(
            "AUTH-013",
            "로그인 실패 잠금",
            "account",
            "High",
            "로그인 실패 시 계정 잠금 정책이 적용되어야 합니다.",
            "pam_faillock 또는 pam_tally2 설정",
            command="grep -rE 'faillock|tally2' /etc/pam.d/ 2>/dev/null | head -1",
            expect={"regex": "pam_faillock|pam_tally"},
            references=REF_ALL,
        ),
        _rule(
            "AUTH-014",
            "PAM 설정",
            "account",
            "Medium",
            "PAM 설정 파일이 존재하고 올바르게 구성되어야 합니다.",
            "/etc/pam.d/ 설정 검토 및 CIS/KISA 기준 적용",
            command="test -d /etc/pam.d && ls /etc/pam.d | wc -l",
            expect={"regex": "^[1-9]"},
        ),
        _rule(
            "AUTH-015",
            "sudo 권한 최소화",
            "account",
            "High",
            "sudo 권한은 최소한의 관리자에게만 부여해야 합니다.",
            "/etc/sudoers 및 /etc/sudoers.d/ 최소 권한 원칙 적용",
            command="grep -v '^#' /etc/sudoers 2>/dev/null | grep -c ALL",
            expect={"regex": "^[0-9]+$"},
            references=REF_ALL,
        ),
    ]


def ssh_rules() -> list[dict[str, Any]]:
    ssh_cfg = (
        "grep -iE '^{key}[[:space:]]' /etc/ssh/sshd_config 2>/dev/null "
        "| tail -1 | awk '{{print $2}}'"
    )
    return [
        _rule(
            "SSH-001",
            "PermitRootLogin=no",
            "network",
            "High",
            "SSH root 직접 로그인을 금지해야 합니다.",
            "sshd_config PermitRootLogin no",
            command=ssh_cfg.format(key="PermitRootLogin"),
            expect={"regex": "(?i)^no$"},
        ),
        _rule(
            "SSH-002",
            "PasswordAuthentication=no 권장",
            "network",
            "High",
            "SSH 패스워드 인증 비활성화를 권장합니다.",
            "sshd_config PasswordAuthentication no (키 기반 인증 사용)",
            command=ssh_cfg.format(key="PasswordAuthentication"),
            expect={"regex": "(?i)^no$"},
        ),
        _rule(
            "SSH-003",
            "Protocol 2 사용",
            "network",
            "Medium",
            "SSH Protocol 2만 사용해야 합니다.",
            "sshd_config Protocol 2 설정",
        ),
        _rule(
            "SSH-004",
            "X11Forwarding 비활성",
            "network",
            "Medium",
            "X11 포워딩을 비활성화해야 합니다.",
            "sshd_config X11Forwarding no",
            command=ssh_cfg.format(key="X11Forwarding"),
            expect={"regex": "(?i)^no$"},
        ),
        _rule(
            "SSH-005",
            "AllowUsers 설정",
            "network",
            "Medium",
            "허용 사용자를 제한하는 AllowUsers 설정을 권장합니다.",
            "sshd_config AllowUsers 설정",
            manual=True,
        ),
        _rule(
            "SSH-006",
            "DenyUsers 설정",
            "network",
            "Medium",
            "차단 사용자 DenyUsers 설정을 검토합니다.",
            "sshd_config DenyUsers 설정",
            manual=True,
        ),
        _rule(
            "SSH-007",
            "MaxAuthTries",
            "network",
            "Medium",
            "SSH 인증 시도 횟수를 제한해야 합니다.",
            "sshd_config MaxAuthTries 4 이하 설정",
            command=ssh_cfg.format(key="MaxAuthTries"),
            expect={"regex": "^[1-4]$"},
        ),
        _rule(
            "SSH-008",
            "LoginGraceTime",
            "network",
            "Low",
            "로그인 유예 시간을 제한해야 합니다.",
            "sshd_config LoginGraceTime 60 이하 설정",
            command=ssh_cfg.format(key="LoginGraceTime"),
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "SSH-009",
            "Idle Timeout",
            "network",
            "Low",
            "SSH 유휴 세션 타임아웃을 설정해야 합니다.",
            "ClientAliveInterval 300, ClientAliveCountMax 0 설정",
            command=ssh_cfg.format(key="ClientAliveInterval"),
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "SSH-010",
            "Banner 설정",
            "network",
            "Low",
            "SSH 접속 시 법적 고지 배너를 표시해야 합니다.",
            "sshd_config Banner /etc/issue.net 설정",
            command=ssh_cfg.format(key="Banner"),
            expect={"regex": "^/.+"},
        ),
        _rule(
            "SSH-011",
            "Ciphers 제한",
            "network",
            "High",
            "취약한 SSH Cipher를 제한해야 합니다.",
            "sshd_config Ciphers 강력 알고리즘만 허용",
            command=ssh_cfg.format(key="Ciphers"),
            expect={"not_contains": "3des-cbc"},
        ),
        _rule(
            "SSH-012",
            "MACs 제한",
            "network",
            "High",
            "취약한 MAC 알고리즘을 제한해야 합니다.",
            "sshd_config MACs 강력 알고리즘만 허용",
            command=ssh_cfg.format(key="MACs"),
            expect={"regex": "."},
        ),
        _rule(
            "SSH-013",
            "KexAlgorithms 제한",
            "network",
            "Medium",
            "취약한 키 교환 알고리즘을 제한해야 합니다.",
            "sshd_config KexAlgorithms 강력 알고리즘만 허용",
            command=ssh_cfg.format(key="KexAlgorithms"),
            expect={"regex": "."},
        ),
        _rule(
            "SSH-014",
            "PermitEmptyPasswords=no",
            "network",
            "High",
            "빈 패스워드 로그인을 금지해야 합니다.",
            "sshd_config PermitEmptyPasswords no",
            command=ssh_cfg.format(key="PermitEmptyPasswords"),
            expect={"regex": "(?i)^no$"},
        ),
        _rule(
            "SSH-015",
            "IgnoreRhosts=yes",
            "network",
            "Medium",
            "rhosts 인증을 무시해야 합니다.",
            "sshd_config IgnoreRhosts yes",
            command=ssh_cfg.format(key="IgnoreRhosts"),
            expect={"regex": "(?i)^yes$"},
        ),
    ]


def file_rules() -> list[dict[str, Any]]:
    stat_mode = "stat -c '%a' {path} 2>/dev/null"
    stat_owner = "stat -c '%U' {path} 2>/dev/null"
    return [
        _rule(
            "FILE-001",
            "/etc/passwd 권한",
            "filesystem",
            "High",
            "/etc/passwd 권한은 644 이하여야 합니다.",
            "chmod 644 /etc/passwd",
            command=stat_mode.format(path="/etc/passwd"),
            expect={"regex": "^644$"},
        ),
        _rule(
            "FILE-002",
            "/etc/shadow 권한",
            "filesystem",
            "High",
            "/etc/shadow 파일은 root만 읽을 수 있어야 합니다.",
            "chmod 400 /etc/shadow && chown root:root /etc/shadow",
        ),
        _rule(
            "FILE-003",
            "/etc/group 권한",
            "filesystem",
            "Medium",
            "/etc/group 권한은 644 이하여야 합니다.",
            "chmod 644 /etc/group",
            command=stat_mode.format(path="/etc/group"),
            expect={"regex": "^644$"},
        ),
        _rule(
            "FILE-004",
            "/etc/gshadow 권한",
            "filesystem",
            "High",
            "/etc/gshadow 권한은 640 이하여야 합니다.",
            "chmod 640 /etc/gshadow",
            command=stat_mode.format(path="/etc/gshadow"),
            expect={"regex": "^640$"},
        ),
        _rule(
            "FILE-005",
            "passwd owner=root",
            "filesystem",
            "Medium",
            "/etc/passwd 소유자는 root여야 합니다.",
            "chown root:root /etc/passwd",
            command=stat_owner.format(path="/etc/passwd"),
            expect={"equals": "root"},
        ),
        _rule(
            "FILE-006",
            "shadow owner=root",
            "filesystem",
            "High",
            "/etc/shadow 소유자는 root여야 합니다.",
            "chown root:root /etc/shadow",
            command=stat_owner.format(path="/etc/shadow"),
            expect={"equals": "root"},
        ),
        _rule(
            "FILE-007",
            "world writable 파일",
            "filesystem",
            "High",
            "world writable 파일이 없어야 합니다.",
            "find / -xdev -type f -perm -0002 검토 후 권한 수정",
            command="find /tmp /var/tmp /dev/shm -xdev -type f -perm -0002 2>/dev/null | wc -l",
            expect={"equals": "0"},
        ),
        _rule(
            "FILE-008",
            "world writable directory",
            "filesystem",
            "High",
            "불필요한 world writable 디렉터리가 없어야 합니다.",
            "find 결과 검토 후 chmod o-w 적용",
            command="find /tmp /var/tmp -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | wc -l",
            expect={"equals": "0"},
        ),
        _rule(
            "FILE-009",
            "SUID 파일",
            "filesystem",
            "High",
            "불필요한 SUID 파일을 제거해야 합니다.",
            "find / -perm -4000 검토 후 불필요 SUID 제거",
            manual=True,
        ),
        _rule(
            "FILE-010",
            "SGID 파일",
            "filesystem",
            "Medium",
            "불필요한 SGID 파일을 제거해야 합니다.",
            "find / -perm -2000 검토 후 불필요 SGID 제거",
            manual=True,
        ),
        _rule(
            "FILE-011",
            "Sticky Bit",
            "filesystem",
            "Medium",
            "/tmp, /var/tmp에 sticky bit가 설정되어야 합니다.",
            "chmod +t /tmp /var/tmp",
            command="stat -c '%a' /tmp 2>/dev/null",
            expect={"regex": "^1[0-7][0-7][0-7]$"},
        ),
        _rule(
            "FILE-012",
            "umask",
            "filesystem",
            "Low",
            "기본 umask가 027 이하여야 합니다.",
            "/etc/profile 또는 /etc/bashrc에 umask 027 설정",
            command="grep -E '^[[:space:]]*umask' /etc/profile /etc/bashrc 2>/dev/null | tail -1",
            expect={"regex": "umask"},
        ),
        _rule(
            "FILE-013",
            "hidden file",
            "filesystem",
            "Low",
            "시스템 디렉터리 내 의심 hidden 파일을 검토합니다.",
            "불필요한 . 파일/디렉터리 제거",
            manual=True,
        ),
        _rule(
            "FILE-014",
            "orphan file",
            "filesystem",
            "Low",
            "소유자 없는(orphan) 파일을 검토합니다.",
            "find / -nouser -o -nogroup 결과 조치",
            command="find /tmp /var/tmp -xdev \\( -nouser -o -nogroup \\) 2>/dev/null | wc -l",
            expect={"equals": "0"},
        ),
        _rule(
            "FILE-015",
            "unowned file",
            "filesystem",
            "Medium",
            "소유자/그룹이 없는 파일을 제거하거나 소유권을 수정합니다.",
            "nouser/nogroup 파일 chown 또는 삭제",
            command="find /etc /var -xdev \\( -nouser -o -nogroup \\) 2>/dev/null | wc -l",
            expect={"equals": "0"},
        ),
    ]


def sys_rules() -> list[dict[str, Any]]:
    sysctl = "sysctl -n {key} 2>/dev/null"
    return [
        _rule(
            "SYS-001",
            "ASLR",
            "kernel",
            "Medium",
            "주소 공간 레이아웃 무작위화(ASLR)가 활성화되어야 합니다.",
            "sysctl kernel.randomize_va_space=2 설정",
            command=sysctl.format(key="kernel.randomize_va_space"),
            expect={"equals": "2"},
        ),
        _rule(
            "SYS-002",
            "IPv4 Forward",
            "kernel",
            "Medium",
            "라우터가 아닌 경우 IP forwarding을 비활성화해야 합니다.",
            "sysctl net.ipv4.ip_forward=0 설정",
        ),
        _rule(
            "SYS-003",
            "IPv6 Disable 여부",
            "kernel",
            "Low",
            "IPv6 미사용 시 비활성화를 검토합니다.",
            "sysctl net.ipv6.conf.all.disable_ipv6=1 설정",
            manual=True,
        ),
        _rule(
            "SYS-004",
            "ICMP Redirect",
            "kernel",
            "Medium",
            "ICMP redirect 수신을 비활성화해야 합니다.",
            "sysctl net.ipv4.conf.all.accept_redirects=0",
            command=sysctl.format(key="net.ipv4.conf.all.accept_redirects"),
            expect={"equals": "0"},
        ),
        _rule(
            "SYS-005",
            "Source Routing",
            "kernel",
            "Medium",
            "소스 라우팅을 비활성화해야 합니다.",
            "sysctl net.ipv4.conf.all.accept_source_route=0",
            command=sysctl.format(key="net.ipv4.conf.all.accept_source_route"),
            expect={"equals": "0"},
        ),
        _rule(
            "SYS-006",
            "TCP Syncookies",
            "kernel",
            "Medium",
            "SYN flood 방어(syncookies)가 활성화되어야 합니다.",
            "sysctl net.ipv4.tcp_syncookies=1",
            command=sysctl.format(key="net.ipv4.tcp_syncookies"),
            expect={"equals": "1"},
        ),
        _rule(
            "SYS-007",
            "Kernel Module Blacklist",
            "kernel",
            "Medium",
            "불필요/취약 커널 모듈이 블랙리스트되어야 합니다.",
            "/etc/modprobe.d/ 에 blacklist 설정",
            command="test -d /etc/modprobe.d && ls /etc/modprobe.d/*.conf 2>/dev/null | wc -l",
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "SYS-008",
            "ptrace 제한",
            "kernel",
            "Medium",
            "ptrace 범위를 제한해야 합니다.",
            "sysctl kernel.yama.ptrace_scope=1 이상",
            command=sysctl.format(key="kernel.yama.ptrace_scope"),
            expect={"regex": "^[1-3]$"},
        ),
        _rule(
            "SYS-009",
            "core dump 제한",
            "kernel",
            "Medium",
            "core dump를 제한해야 합니다.",
            "/etc/security/limits.conf * hard core 0 설정",
            command="grep -E '^\\*.*hard.*core' /etc/security/limits.conf 2>/dev/null | head -1",
            expect={"regex": "core"},
        ),
        _rule(
            "SYS-010",
            "sysctl 설정",
            "kernel",
            "Medium",
            "/etc/sysctl.conf 또는 /etc/sysctl.d/ 설정이 존재해야 합니다.",
            "CIS 권고 sysctl 파라미터 일괄 적용",
            command="test -f /etc/sysctl.conf -o -d /etc/sysctl.d; echo $?",
            expect={"equals": "0"},
        ),
    ]


def srv_rules() -> list[dict[str, Any]]:
    svc_check = (
        "systemctl is-enabled {svc} 2>/dev/null || "
        "rpm -q {pkg} 2>/dev/null || dpkg -l {pkg} 2>/dev/null"
    )
    services = [
        ("SRV-001", "telnet 제거", "telnet", "telnet"),
        ("SRV-002", "rsh 제거", "rsh", "rsh-server"),
        ("SRV-003", "rexec 제거", "rexec", "rexec"),
        ("SRV-004", "talk 제거", "talk", "talk"),
        ("SRV-005", "tftp 제거", "tftp", "tftp"),
        ("SRV-006", "ftp 사용 여부", "ftp", "vsftpd"),
        ("SRV-007", "finger 제거", "finger", "finger"),
        ("SRV-008", "NIS 제거", "ypbind", "nis"),
        ("SRV-009", "avahi 제거", "avahi-daemon", "avahi-daemon"),
        ("SRV-010", "cups 제거", "cups", "cups"),
    ]
    rules = []
    for rule_id, title, svc, pkg in services:
        rules.append(
            _rule(
                rule_id,
                title,
                "service",
                "High" if rule_id != "SRV-006" else "Medium",
                f"{title} — 불필요한 레거시 서비스는 비활성화/제거해야 합니다.",
                f"{svc} 서비스 중지 및 패키지 제거",
                command=f"systemctl is-active {svc} 2>/dev/null || echo inactive",
                expect={"regex": "(?i)inactive|failed|unknown"},
            )
        )
    return rules


def net_rules() -> list[dict[str, Any]]:
    return [
        _rule(
            "NET-001",
            "firewalld 활성",
            "network",
            "High",
            "RHEL 계열에서 firewalld가 활성화되어야 합니다.",
            "systemctl enable --now firewalld",
            command="systemctl is-active firewalld 2>/dev/null || echo inactive",
            expect={"regex": "(?i)^active"},
            applies_to=["rhel", "rocky"],
        ),
        _rule(
            "NET-002",
            "ufw 활성",
            "network",
            "High",
            "Debian 계열에서 ufw가 활성화되어야 합니다.",
            "ufw enable",
            command="ufw status 2>/dev/null | head -1",
            expect={"contains": "active"},
            applies_to=["ubuntu", "debian"],
        ),
        _rule(
            "NET-003",
            "기본 정책 DROP",
            "network",
            "High",
            "방화벽 기본 정책이 DROP/REJECT인지 검토합니다.",
            "iptables/firewalld 기본 정책 강화",
            manual=True,
        ),
        _rule(
            "NET-004",
            "불필요 포트",
            "network",
            "High",
            "불필요한 개방 포트가 없어야 합니다.",
            "ss -tuln 결과 검토 후 불필요 포트 차단",
            command="ss -tuln 2>/dev/null | wc -l",
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "NET-005",
            "LISTEN 서비스",
            "network",
            "Medium",
            "LISTEN 중인 서비스를 검토합니다.",
            "ss -tulpn 결과 검토",
            command="ss -tln 2>/dev/null | grep LISTEN | wc -l",
            expect={"regex": "^[0-9]+$"},
        ),
        _rule(
            "NET-006",
            "tcp wrapper",
            "network",
            "Low",
            "tcp wrapper(hosts.allow/deny) 설정을 검토합니다.",
            "/etc/hosts.allow, /etc/hosts.deny 설정",
            command="test -f /etc/hosts.deny; echo $?",
            expect={"equals": "0"},
        ),
        _rule(
            "NET-007",
            "IPv6 정책",
            "network",
            "Low",
            "IPv6 네트워크 정책을 검토합니다.",
            "IPv6 미사용 시 비활성화",
            manual=True,
        ),
        _rule(
            "NET-008",
            "DNS 설정",
            "network",
            "Medium",
            "/etc/resolv.conf DNS 설정이 올바른지 확인합니다.",
            "신뢰할 수 있는 DNS 서버 설정",
            command="test -f /etc/resolv.conf; echo $?",
            expect={"equals": "0"},
        ),
        _rule(
            "NET-009",
            "NTP",
            "network",
            "Medium",
            "시간 동기화(NTP)가 설정되어야 합니다.",
            "ntpd 또는 chronyd 활성화",
            command="systemctl is-active ntpd 2>/dev/null || systemctl is-active chronyd 2>/dev/null || echo inactive",
            expect={"regex": "(?i)active"},
        ),
        _rule(
            "NET-010",
            "chrony",
            "network",
            "Medium",
            "chrony 시간 동기화 서비스를 권장합니다.",
            "chronyd 활성화 및 NTP 서버 설정",
            command="systemctl is-active chronyd 2>/dev/null || echo inactive",
            expect={"regex": "(?i)active|inactive"},
        ),
    ]


def log_rules() -> list[dict[str, Any]]:
    return [
        _rule("LOG-001", "rsyslog", "log", "High", "rsyslog가 설치·실행되어야 합니다.", "rsyslog 활성화", command="systemctl is-active rsyslog 2>/dev/null || echo inactive", expect={"regex": "(?i)active"}),
        _rule("LOG-002", "journald", "log", "Medium", "systemd-journald가 동작해야 합니다.", "journald 설정 검토", command="systemctl is-active systemd-journald 2>/dev/null || echo inactive", expect={"regex": "(?i)active"}),
        _rule("LOG-003", "auditd", "log", "High", "auditd가 설치·실행되어야 합니다.", "auditd 활성화 및 규칙 설정", command="systemctl is-active auditd 2>/dev/null || echo inactive", expect={"regex": "(?i)active"}),
        _rule("LOG-004", "logrotate", "log", "Medium", "logrotate 설정이 존재해야 합니다.", "/etc/logrotate.conf 검토", command="test -f /etc/logrotate.conf; echo $?", expect={"equals": "0"}),
        _rule("LOG-005", "로그 보관기간", "log", "Medium", "로그 보관 기간 정책이 설정되어야 합니다.", "logrotate rotate/weekly 설정", manual=True),
        _rule("LOG-006", "auth.log", "log", "High", "인증 로그(auth.log/secure)가 기록되어야 합니다.", "rsyslog auth 설정 확인", command="test -f /var/log/auth.log -o -f /var/log/secure; echo $?", expect={"equals": "0"}),
        _rule("LOG-007", "secure 로그", "log", "High", "secure 로그 파일 존재 및 권한 확인", "secure 로그 권한 640 이하", command="test -f /var/log/secure -o -f /var/log/auth.log; echo $?", expect={"equals": "0"}),
        _rule("LOG-008", "audit 로그", "log", "High", "audit 로그가 기록되어야 합니다.", "auditd rules 설정", command="test -f /var/log/audit/audit.log; echo $?", expect={"regex": "^[01]$"}),
        _rule("LOG-009", "원격 로그", "log", "Medium", "원격 syslog 전송 설정을 검토합니다.", "rsyslog @@server 설정", manual=True),
        _rule("LOG-010", "로그 권한", "log", "Medium", "로그 파일 권한이 적절해야 합니다.", "chmod 640 /var/log/*", command="stat -c '%a' /var/log/auth.log 2>/dev/null || stat -c '%a' /var/log/secure 2>/dev/null", expect={"regex": "^[0-6][0-4][0-0]$"}),
    ]


def pkg_rules() -> list[dict[str, Any]]:
    pkgs = [
        ("PKG-001", "최신 패치", "High", "시스템 패치가 최신 상태인지 확인합니다.", "yum/dnf/apt update 적용"),
        ("PKG-002", "GPG Key", "High", "패키지 GPG 키가 구성되어야 합니다.", "rpm -qa gpg-pubkey 또는 apt-key 검토"),
        ("PKG-003", "Repository", "Medium", "공식 저장소만 사용해야 합니다.", "비공식 repo 제거"),
        ("PKG-004", "미사용 패키지", "Low", "미사용 패키지를 제거합니다.", "package-cleanup 또는 apt autoremove"),
        ("PKG-005", "취약 패키지", "High", "알려진 취약 패키지 버전을 검토합니다.", "CVE 모니터링 및 패치"),
        ("PKG-006", "openssl", "High", "openssl 패키지 버전 확인", "openssl 최신 패치 적용"),
        ("PKG-007", "openssh", "High", "openssh 패키지 버전 확인", "openssh 최신 패치 적용"),
        ("PKG-008", "glibc", "High", "glibc 패키지 버전 확인", "glibc 최신 패치 적용"),
        ("PKG-009", "kernel", "High", "커널 패키지 버전 확인", "커널 최신 패치 적용"),
        ("PKG-010", "sudo", "High", "sudo 패키지 버전 확인", "sudo 최신 패치 적용"),
    ]
    rules = []
    for rule_id, title, severity, desc, remediation in pkgs:
        if rule_id == "PKG-001":
            cmd = "dnf check-update -q 2>/dev/null | wc -l || apt list --upgradable 2>/dev/null | wc -l"
            exp: dict[str, Any] | None = {"regex": "^[0-9]+$"}
        elif rule_id in ("PKG-006", "PKG-007", "PKG-008", "PKG-009", "PKG-010"):
            pkg_map = {
                "PKG-006": "openssl",
                "PKG-007": "openssh",
                "PKG-008": "glibc",
                "PKG-009": "kernel",
                "PKG-010": "sudo",
            }
            pkg = pkg_map[rule_id]
            cmd = f"rpm -q {pkg} 2>/dev/null || dpkg -l {pkg} 2>/dev/null | tail -1"
            exp = {"regex": "."}
        elif rule_id == "PKG-002":
            cmd = "rpm -qa gpg-pubkey 2>/dev/null | wc -l || apt-key list 2>/dev/null | wc -l"
            exp = {"regex": "^[1-9]"}
        else:
            cmd = None
            exp = None
        rules.append(
            _rule(
                rule_id,
                title,
                "package",
                severity,
                desc,
                remediation,
                command=cmd,
                expect=exp,
                manual=cmd is None,
            )
        )
    return rules


def cron_rules() -> list[dict[str, Any]]:
    return [
        _rule("CRON-001", "cron 권한", "cron", "High", "/etc/crontab 및 cron 디렉터리 권한 확인", "chmod 600 /etc/crontab", command="stat -c '%a' /etc/crontab 2>/dev/null", expect={"regex": "^600$"}),
        _rule("CRON-002", "at 권한", "cron", "Medium", "at 서비스 접근 권한 제한", "/etc/at.allow 설정", command="test -f /etc/at.allow -o -f /etc/at.deny; echo $?", expect={"equals": "0"}),
        _rule("CRON-003", "cron.allow", "cron", "High", "cron.allow로 cron 접근 제한", "/etc/cron.allow 설정", command="test -f /etc/cron.allow -o -f /etc/cron.deny; echo $?", expect={"equals": "0"}),
        _rule("CRON-004", "cron.d", "cron", "Medium", "/etc/cron.d 파일 권한 확인", "cron.d 내 파일 640 이하", command="find /etc/cron.d -type f -perm /037 2>/dev/null | wc -l", expect={"equals": "0"}),
        _rule("CRON-005", "root cron", "cron", "Medium", "root crontab 내용 검토", "crontab -l 검토", command="crontab -l -u root 2>/dev/null | wc -l", expect={"regex": "^[0-9]+$"}),
    ]


def db_rules() -> list[dict[str, Any]]:
    return [
        _rule("DB-001", "MySQL root 원격", "database", "High", "MySQL root 원격 접속 금지", "bind-address 127.0.0.1 설정", command="grep -r bind-address /etc/mysql/ 2>/dev/null | head -1", expect={"regex": "127.0.0.1|localhost"}),
        _rule("DB-002", "PostgreSQL trust", "database", "High", "PostgreSQL trust 인증 제거", "pg_hba.conf md5/scram 설정", command="grep -r trust /etc/postgresql/ 2>/dev/null | grep -v '^#' | wc -l", expect={"equals": "0"}),
        _rule("DB-003", "Oracle Listener", "database", "High", "Oracle Listener 보안 설정", "listener.ora PASSWORD 설정", manual=True),
        _rule("DB-004", "ClickHouse", "database", "Medium", "ClickHouse 인증 설정", "users.xml password 설정", manual=True),
        _rule("DB-005", "MongoDB 인증", "database", "High", "MongoDB 인증 활성화", "authorization enabled", command="grep -r authorization /etc/mongod.conf 2>/dev/null | head -1", expect={"regex": "enabled|true"}),
        _rule("DB-006", "Redis 인증", "database", "High", "Redis requirepass 설정", "requirepass 설정", command="grep -E '^requirepass' /etc/redis/redis.conf 2>/dev/null", expect={"regex": "requirepass"}),
        _rule("DB-007", "Elasticsearch 인증", "database", "High", "Elasticsearch 인증/X-Pack 설정", "xpack.security.enabled true", manual=True),
    ]


def web_rules() -> list[dict[str, Any]]:
    return [
        _rule("WEB-001", "Apache ServerTokens", "web", "Medium", "ServerTokens Prod 설정", "ServerTokens Prod", command="grep -ri ServerTokens /etc/apache2/ /etc/httpd/ 2>/dev/null | grep -v '#' | head -1", expect={"regex": "Prod"}),
        _rule("WEB-002", "ServerSignature", "web", "Medium", "ServerSignature Off 설정", "ServerSignature Off", command="grep -ri ServerSignature /etc/apache2/ /etc/httpd/ 2>/dev/null | grep -v '#' | head -1", expect={"regex": "Off"}),
        _rule("WEB-003", "Directory Listing", "web", "High", "디렉터리 리스팅 비활성화", "Options -Indexes", command="grep -ri Indexes /etc/apache2/ /etc/httpd/ 2>/dev/null | grep -v '#' | head -1", expect={"regex": "-Indexes|None"}),
        _rule("WEB-004", "TLS1.0", "web", "High", "TLS 1.0 비활성화", "SSLProtocol -TLSv1", command="grep -ri SSLProtocol /etc/apache2/ /etc/nginx/ /etc/httpd/ 2>/dev/null | head -1", expect={"not_contains": "TLSv1 "}),
        _rule("WEB-005", "TLS1.1", "web", "High", "TLS 1.1 비활성화", "SSLProtocol -TLSv1.1", command="grep -ri SSLProtocol /etc/apache2/ /etc/nginx/ /etc/httpd/ 2>/dev/null | head -1", expect={"not_contains": "TLSv1.1"}),
        _rule("WEB-006", "SSL Cipher", "web", "High", "강력한 SSL Cipher 설정", "HIGH:!aNULL:!MD5", command="grep -ri SSLCipherSuite /etc/apache2/ /etc/nginx/ /etc/httpd/ 2>/dev/null | head -1", expect={"regex": "."}),
        _rule("WEB-007", "HSTS", "web", "Medium", "HSTS 헤더 설정", "Header always set Strict-Transport-Security", manual=True),
        _rule("WEB-008", "HTTP Header", "web", "Medium", "보안 HTTP 헤더 설정", "X-Frame-Options, X-Content-Type-Options", manual=True),
        _rule("WEB-009", "PHP expose_php", "web", "Medium", "expose_php Off", "php.ini expose_php = Off", command="grep -r expose_php /etc/php* 2>/dev/null | grep -v ';' | head -1", expect={"regex": "Off"}),
        _rule("WEB-010", "Tomcat Manager", "web", "High", "Tomcat Manager 기본 계정 제거", "tomcat-users.xml 검토", manual=True),
    ]


def doc_rules() -> list[dict[str, Any]]:
    return [
        _rule("DOC-001", "Docker Root", "container", "High", "Docker 데몬 rootless 또는 접근 제한", "docker 그룹 최소화", command="getent group docker 2>/dev/null | wc -l", expect={"regex": "^[01]$"}),
        _rule("DOC-002", "Privileged", "container", "High", "privileged 컨테이너 사용 금지", "docker inspect 검토", manual=True),
        _rule("DOC-003", "Host Network", "container", "High", "--network host 사용 금지", "docker ps 검토", manual=True),
        _rule("DOC-004", "Volume Mount", "container", "High", "민감 경로 볼륨 마운트 제한", "docker inspect 검토", manual=True),
        _rule("DOC-005", "Docker Socket", "container", "High", "/var/run/docker.sock 마운트 금지", "컨테이너 inspect 검토", manual=True),
        _rule("DOC-006", "Latest Image", "container", "Medium", "latest 태그 사용 지양", "고정 버전 태그 사용", manual=True),
        _rule("DOC-007", "Image Scan", "container", "Medium", "컨테이너 이미지 취약점 스캔", "Trivy/Clair 등 도입", manual=True),
    ]


def k8s_rules() -> list[dict[str, Any]]:
    return [
        _rule("K8S-001", "API Server TLS", "container", "High", "K8s API Server TLS 설정", "kube-apiserver TLS 검증", manual=True),
        _rule("K8S-002", "RBAC", "container", "High", "RBAC 활성화", "authorization-mode=RBAC", command="kubectl version --client 2>/dev/null | head -1", expect={"regex": "Client Version"}),
        _rule("K8S-003", "Pod Security", "container", "High", "Pod Security Standards 적용", "PSA/PSP 정책 적용", manual=True),
        _rule("K8S-004", "Secret Encryption", "container", "High", "etcd Secret 암호화", "encryption-provider-config", manual=True),
        _rule("K8S-005", "Audit Log", "container", "High", "K8s Audit Log 활성화", "audit-policy.yaml 설정", manual=True),
    ]


def fin_rules() -> list[dict[str, Any]]:
    fin_ref = {"cis": False, "kisa": True, "financial": True}
    items = [
        ("FIN-001", "개인정보 파일 암호화"),
        ("FIN-002", "계정 권한 이력 관리"),
        ("FIN-003", "관리자 접속 이력"),
        ("FIN-004", "무결성 검증(AIDE 등)"),
        ("FIN-005", "백신/EDR 설치 여부"),
        ("FIN-006", "USB 차단 정책"),
        ("FIN-007", "로그 위변조 방지"),
        ("FIN-008", "관리자 이중 인증(MFA)"),
        ("FIN-009", "중요 파일 변경 감시"),
        ("FIN-010", "백업 및 복구 정책"),
    ]
    rules = []
    for rule_id, title in items:
        extra_cmd = None
        extra_exp = None
        if rule_id == "FIN-004":
            extra_cmd = "test -f /var/lib/aide/aide.db -o -f /var/lib/aide/aide.db.gz; echo $?"
            extra_exp = {"regex": "^[01]$"}
        elif rule_id == "FIN-005":
            extra_cmd = "systemctl list-units --type=service 2>/dev/null | grep -iE 'edr|antivirus|clam' | wc -l"
            extra_exp = {"regex": "^[0-9]+$"}
        rules.append(
            _rule(
                rule_id,
                title,
                "financial",
                "High",
                f"금융권 특화: {title} 점검",
                f"{title} 관련 정책·도구 도입 및 운영 절차 수립",
                command=extra_cmd,
                expect=extra_exp,
                manual=extra_cmd is None,
                references=fin_ref,
            )
        )
    return rules


CATEGORIES: list[tuple[str, callable]] = [
    ("auth", auth_rules),
    ("ssh", ssh_rules),
    ("file", file_rules),
    ("sys", sys_rules),
    ("srv", srv_rules),
    ("net", net_rules),
    ("log", log_rules),
    ("pkg", pkg_rules),
    ("cron", cron_rules),
    ("db", db_rules),
    ("web", web_rules),
    ("docker", doc_rules),
    ("k8s", k8s_rules),
    ("financial", fin_rules),
]


def main() -> None:
    COMMON_DIR.mkdir(parents=True, exist_ok=True)
    total = 0
    for name, builder in CATEGORIES:
        rules = builder()
        path = COMMON_DIR / f"{name}.yaml"
        path.write_text(
            yaml.dump(rules, allow_unicode=True, sort_keys=False, default_flow_style=False),
            encoding="utf-8",
        )
        total += len(rules)
        print(f"Wrote {path.name}: {len(rules)} rules")
    print(f"Total: {total} rules in {COMMON_DIR}")


if __name__ == "__main__":
    main()
