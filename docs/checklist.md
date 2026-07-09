# 점검 항목 체크리스트

CIS Benchmark, KISA, 금융권(FSI) 기준을 통합한 **139개** 공통 점검 항목입니다.
OS별 `applies_to` 필터 적용 후 **138개**가 실행되며, `enterprise` 프로파일로 전체 진단할 수 있습니다.

> 상세 룰 정의: `rules/common/<카테고리>.yaml`  
> OS/버전 오버라이드: `rules/<family>/`, `rules/<family><major>/`  
> 프로파일별 범위: [profiles.md](profiles.md)  
> 룰 작성 가이드: [rules.md](rules.md)

### OS/버전별 차이 요약

| 룰 ID | common | ubuntu/debian | rhel/rocky | rhel9/rocky9 |
|-------|--------|---------------|------------|--------------|
| AUTH-008 | generic pam | `common-password` | `system-auth` | — |
| AUTH-013 | generic faillock | — | — | `faillock.conf` |
| NET-001 | firewalld | 제외 (`applies_to`) | 실행 | 실행 |
| NET-002 | ufw | 실행 (`applies_to`) | 제외 | 제외 |

---

## 1. 계정 및 인증 (AUTH) — 15개

| ID | 점검항목 | CIS | KISA | 금융 | 룰 파일 |
|----|---------|:---:|:----:|:----:|---------|
| AUTH-001 | root 원격 로그인 금지 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-002 | root 비밀번호 정책 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-003 | UID 0 계정 확인 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-004 | 불필요 계정 삭제 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-005 | 휴면계정 잠금 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-006 | shell 없는 계정 확인 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-007 | 패스워드 최소길이 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-008 | 패스워드 복잡도 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-009 | Password History | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-010 | Password Max Days | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-011 | Password Min Days | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-012 | Password Warning | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-013 | 로그인 실패 잠금 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-014 | PAM 설정 | ✔ | ✔ | ✔ | auth.yaml |
| AUTH-015 | sudo 권한 최소화 | ✔ | ✔ | ✔ | auth.yaml |

---

## 2. SSH 보안 (SSH) — 15개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| SSH-001 | PermitRootLogin=no | ssh.yaml |
| SSH-002 | PasswordAuthentication=no 권장 | ssh.yaml |
| SSH-003 | Protocol 2 사용 | ssh.yaml |
| SSH-004 | X11Forwarding 비활성 | ssh.yaml |
| SSH-005 | AllowUsers 설정 | ssh.yaml |
| SSH-006 | DenyUsers 설정 | ssh.yaml |
| SSH-007 | MaxAuthTries | ssh.yaml |
| SSH-008 | LoginGraceTime | ssh.yaml |
| SSH-009 | Idle Timeout | ssh.yaml |
| SSH-010 | Banner 설정 | ssh.yaml |
| SSH-011 | Ciphers 제한 | ssh.yaml |
| SSH-012 | MACs 제한 | ssh.yaml |
| SSH-013 | KexAlgorithms 제한 | ssh.yaml |
| SSH-014 | PermitEmptyPasswords=no | ssh.yaml |
| SSH-015 | IgnoreRhosts=yes | ssh.yaml |

---

## 3. 파일 및 디렉터리 (FILE) — 15개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| FILE-001 | /etc/passwd 권한 | file.yaml |
| FILE-002 | /etc/shadow 권한 | file.yaml |
| FILE-003 | /etc/group 권한 | file.yaml |
| FILE-004 | /etc/gshadow 권한 | file.yaml |
| FILE-005 | passwd owner=root | file.yaml |
| FILE-006 | shadow owner=root | file.yaml |
| FILE-007 | world writable 파일 | file.yaml |
| FILE-008 | world writable directory | file.yaml |
| FILE-009 | SUID 파일 | file.yaml |
| FILE-010 | SGID 파일 | file.yaml |
| FILE-011 | Sticky Bit | file.yaml |
| FILE-012 | umask | file.yaml |
| FILE-013 | hidden file | file.yaml |
| FILE-014 | orphan file | file.yaml |
| FILE-015 | unowned file | file.yaml |

---

## 4. 커널 및 시스템 (SYS) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| SYS-001 | ASLR | sys.yaml |
| SYS-002 | IPv4 Forward | sys.yaml |
| SYS-003 | IPv6 Disable 여부 | sys.yaml |
| SYS-004 | ICMP Redirect | sys.yaml |
| SYS-005 | Source Routing | sys.yaml |
| SYS-006 | TCP Syncookies | sys.yaml |
| SYS-007 | Kernel Module Blacklist | sys.yaml |
| SYS-008 | ptrace 제한 | sys.yaml |
| SYS-009 | core dump 제한 | sys.yaml |
| SYS-010 | sysctl 설정 | sys.yaml |

---

## 5. 서비스 (SRV) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| SRV-001 | telnet 제거 | srv.yaml |
| SRV-002 | rsh 제거 | srv.yaml |
| SRV-003 | rexec 제거 | srv.yaml |
| SRV-004 | talk 제거 | srv.yaml |
| SRV-005 | tftp 제거 | srv.yaml |
| SRV-006 | ftp 사용 여부 | srv.yaml |
| SRV-007 | finger 제거 | srv.yaml |
| SRV-008 | NIS 제거 | srv.yaml |
| SRV-009 | avahi 제거 | srv.yaml |
| SRV-010 | cups 제거 | srv.yaml |

---

## 6. 네트워크 (NET) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| NET-001 | iptables/firewalld 활성 | net.yaml |
| NET-002 | ufw 활성 | net.yaml |
| NET-003 | 기본 정책 DROP | net.yaml |
| NET-004 | 불필요 포트 | net.yaml |
| NET-005 | LISTEN 서비스 | net.yaml |
| NET-006 | tcp wrapper | net.yaml |
| NET-007 | IPv6 정책 | net.yaml |
| NET-008 | DNS 설정 | net.yaml |
| NET-009 | NTP | net.yaml |
| NET-010 | chrony | net.yaml |

---

## 7. 로깅 (LOG) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| LOG-001 | rsyslog | log.yaml |
| LOG-002 | journald | log.yaml |
| LOG-003 | auditd | log.yaml |
| LOG-004 | logrotate | log.yaml |
| LOG-005 | 로그 보관기간 | log.yaml |
| LOG-006 | auth.log | log.yaml |
| LOG-007 | secure 로그 | log.yaml |
| LOG-008 | audit 로그 | log.yaml |
| LOG-009 | 원격 로그 | log.yaml |
| LOG-010 | 로그 권한 | log.yaml |

---

## 8. 패키지 (PKG) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| PKG-001 | 최신 패치 | pkg.yaml |
| PKG-002 | GPG Key | pkg.yaml |
| PKG-003 | Repository | pkg.yaml |
| PKG-004 | 미사용 패키지 | pkg.yaml |
| PKG-005 | 취약 패키지 | pkg.yaml |
| PKG-006 | openssl | pkg.yaml |
| PKG-007 | openssh | pkg.yaml |
| PKG-008 | glibc | pkg.yaml |
| PKG-009 | kernel | pkg.yaml |
| PKG-010 | sudo | pkg.yaml |

---

## 9. Cron (CRON) — 5개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| CRON-001 | cron 권한 | cron.yaml |
| CRON-002 | at 권한 | cron.yaml |
| CRON-003 | cron.allow | cron.yaml |
| CRON-004 | cron.d | cron.yaml |
| CRON-005 | root cron | cron.yaml |

---

## 10. 데이터베이스 (DB) — 7개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| DB-001 | MySQL root 원격 | db.yaml |
| DB-002 | PostgreSQL trust | db.yaml |
| DB-003 | Oracle Listener | db.yaml |
| DB-004 | ClickHouse | db.yaml |
| DB-005 | MongoDB 인증 | db.yaml |
| DB-006 | Redis 인증 | db.yaml |
| DB-007 | Elasticsearch 인증 | db.yaml |

---

## 11. 웹/WAS (WEB) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| WEB-001 | Apache ServerTokens | web.yaml |
| WEB-002 | ServerSignature | web.yaml |
| WEB-003 | Directory Listing | web.yaml |
| WEB-004 | TLS1.0 | web.yaml |
| WEB-005 | TLS1.1 | web.yaml |
| WEB-006 | SSL Cipher | web.yaml |
| WEB-007 | HSTS | web.yaml |
| WEB-008 | HTTP Header | web.yaml |
| WEB-009 | PHP expose_php | web.yaml |
| WEB-010 | Tomcat Manager | web.yaml |

---

## 12. Docker (DOC) — 7개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| DOC-001 | Docker Root | docker.yaml |
| DOC-002 | Privileged | docker.yaml |
| DOC-003 | Host Network | docker.yaml |
| DOC-004 | Volume Mount | docker.yaml |
| DOC-005 | Docker Socket | docker.yaml |
| DOC-006 | Latest Image | docker.yaml |
| DOC-007 | Image Scan | docker.yaml |

---

## 13. Kubernetes (K8S) — 5개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| K8S-001 | API Server TLS | k8s.yaml |
| K8S-002 | RBAC | k8s.yaml |
| K8S-003 | Pod Security | k8s.yaml |
| K8S-004 | Secret Encryption | k8s.yaml |
| K8S-005 | Audit Log | k8s.yaml |

---

## 14. 금융권 특화 (FIN) — 10개

| ID | 점검항목 | 룰 파일 |
|----|---------|---------|
| FIN-001 | 개인정보 파일 암호화 | financial.yaml |
| FIN-002 | 계정 권한 이력 관리 | financial.yaml |
| FIN-003 | 관리자 접속 이력 | financial.yaml |
| FIN-004 | 무결성 검증(AIDE 등) | financial.yaml |
| FIN-005 | 백신/EDR 설치 여부 | financial.yaml |
| FIN-006 | USB 차단 정책 | financial.yaml |
| FIN-007 | 로그 위변조 방지 | financial.yaml |
| FIN-008 | 관리자 이중 인증(MFA) | financial.yaml |
| FIN-009 | 중요 파일 변경 감시 | financial.yaml |
| FIN-010 | 백업 및 복구 정책 | financial.yaml |

---

## 점검 방식 요약

| 방식 | 설명 | 해당 항목 예시 |
|------|------|---------------|
| **자동** | `command` + `expect`로 PASS/FAIL 판정 | AUTH-003, SSH-001, FILE-001 |
| **Python Scanner** | 전용 파서로 정밀 점검 | AUTH-001, SSH-003, FILE-002, SYS-002 |
| **수동 (MANUAL)** | `manual: true` — 담당자 검토 필요 | AUTH-004, FIN-001, DOC-002 |

## 확장 ID 체계 (향후)

실무 확장 시 아래 범위로 항목을 추가할 수 있습니다.

| 접두사 | 권장 범위 | 영역 |
|--------|----------|------|
| AUTH | 001–050 | 계정·인증 |
| SSH | 001–040 | SSH |
| FILE | 001–070 | 파일·권한 |
| SYS | 001–050 | 커널·시스템 |
| NET | 001–060 | 네트워크 |
| SRV | 001–080 | 서비스 |
| LOG | 001–040 | 로깅 |
| PKG | 001–050 | 패키지 |
| DB | 001–100 | DB |
| WEB | 001–100 | 웹/WAS |
| DOC | 001–050 | Docker |
| K8S | 001–050 | Kubernetes |
| FIN | 001–050 | 금융권 |
| CLOUD | 001–050 | 클라우드 (AWS/Azure/GCP) |
