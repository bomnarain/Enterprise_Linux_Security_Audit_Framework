# Enterprise Linux Security Audit Framework

Enterprise급 리눅스 보안 취약점 진단 및 리포팅 자동화 프레임워크입니다.
**모듈화(Modular)** 및 **데이터 주도(Data-Driven)** 방식으로 설계되었으며,
**단일 바이너리(One Binary)** 로 배포되어 Python 미설치·오프라인 환경에서도 동작합니다.

---

## 프로젝트 목표

| 영역 | 지원 범위 |
|------|-----------|
| **기준** | CIS Benchmark, KISA, 금융권(FSI) — **139개 공통 룰** |
| **OS** | Debian, Ubuntu, Rocky, RHEL, AlmaLinux, CentOS |
| **OS 버전** | 메이저 버전 인식 + `rhel9/`, `rocky9/` 버전 오버라이드 |
| **리포트** | HTML, Markdown, JSON |
| **룰 엔진** | Python Scanner (4개) + YAML Generic Command (135개) |

---

## 핵심 요구사항

| 요구사항 | 구현 |
|---------|------|
| Python 미설치 서버 실행 | PyInstaller 단일 바이너리 |
| 오프라인 동작 | rules/profiles/template 내장 |
| 5개 OS 계열 + 버전 | ubuntu / debian / rocky / rhel + major version |
| 역할별 진단 | enterprise, webserver, dbserver, docker, kubernetes |
| 룰 확장 | 바이너리 옆 `rules/` YAML 추가 (재빌드 불필요) |
| 룰 검증 | `--validate-rules` CLI + `app/core/validator.py` |
| OS별 차이 반영 | 3단계 레이어 + `applies_to` 필터 |

---

## 시스템 컴포넌트

### 1) Configuration & Policy Layer

* **Rule Set:** `rules/common/` — 139개 공통 룰
* **OS Override:** `rules/<family>/` — 계열별 명령·기준 오버라이드
* **Version Override:** `rules/<family><major>/` — 버전별 오버라이드 (rhel9, rocky9)
* **applies_to:** 계열 전용 룰 필터 (NET-001 firewalld, NET-002 ufw)
* **Profile:** `profiles/` — 모듈·ID 기반 필터링
* **Validator:** `app/core/validator.py` — YAML 스키마 검증

### 2) Execution Engine Layer

* **AuditController** — init → load → execute → report + list/validate
* **RuleLoader** — 3단계 레이어 병합 + applies_to
* **ParallelExecutor** — ThreadPoolExecutor 병렬 검사
* **ScannerRegistry** — Python Scanner 자동 탐색 (4개)
* **GenericCommandScanner** — YAML command/expect, 숫자 비교, all_of/any_of

### 3) Audit Modules Layer

| 모듈 | 룰 접두사 | Scanner |
|------|----------|---------|
| account | AUTH | RootRemoteLoginScanner (AUTH-001) |
| network | SSH, NET | SshProtocolScanner (SSH-003) |
| filesystem | FILE | ShadowPermissionScanner (FILE-002) |
| kernel | SYS | IpForwardScanner (SYS-002) |
| service | SRV | Generic |
| log | LOG | Generic |
| package | PKG | Generic |
| cron | CRON | Generic |
| database | DB | Generic |
| web | WEB | Generic |
| container | DOC, K8S | Generic |
| financial | FIN | Generic (대부분 manual) |

### 4) Reporting Engine Layer

* **AuditReport** — Pass/Fail/Manual/Error 통계, 점수(%)
* **HTML / Markdown / JSON** 리포트 생성

---

## 데이터 흐름

```
sudo ./sec_audit --profile enterprise --os rhel --os-version 9
       │
       ▼
  [Init]  스캐너 등록 (4개), output/logs 준비
       │
       ▼
  [Detect]  OS family=rhel, version=9
       │
       ▼
  [Load]  common(139) → rhel/ → rhel9/ → applies_to 필터 → 138개
       │
       ▼
  [Profile]  enterprise 모듈 필터
       │
       ▼
  [Execute]  Python Scanner / Generic / Manual 병렬 실행
       │
       ▼
  [Report]  output/audit_report.{html,md,json}
```

---

## 기술 스택

| 항목 | 선택 |
|------|------|
| 언어 | Python 3.11+ |
| 데이터 | YAML / JSON |
| 시스템 연동 | subprocess (shell=False), pathlib, stat |
| 템플릿 | Jinja2 |
| 패키징 | PyInstaller |

---

## 문서

| 문서 | 내용 |
|------|------|
| [README.md](README.md) | 빠른 시작, CLI |
| [docs/checklist.md](docs/checklist.md) | 139개 점검 항목 |
| [docs/rules.md](docs/rules.md) | 룰 작성, OS/버전 오버라이드 |
| [docs/profiles.md](docs/profiles.md) | 프로파일 |
| [Architecture.md](Architecture.md) | 기술 아키텍처 |

---

## 핵심 고려사항

1. **Read-Only** — 진단은 시스템을 변경하지 않습니다.
2. **Root 권한** — 전체 점검을 위해 `sudo` 실행 권장.
3. **OS 차이 반영** — 3단계 레이어 + applies_to로 계열·버전별 명령 분기.
4. **설정 파싱** — 주석 처리된 sshd_config 항목과 활성 설정을 구분.
5. **확장성** — 단순 룰은 YAML (재빌드 불필요), 복잡한 룰은 Python Scanner.
6. **품질 보증** — `--validate-rules`로 룰 스키마 사전 검증.
