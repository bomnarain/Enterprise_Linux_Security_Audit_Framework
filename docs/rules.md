# 룰 작성 가이드

## 룰 위치

```
rules/
├── common/          # 공통 룰 (139개)
├── ubuntu/          # Ubuntu 계열 오버라이드
├── debian/          # Debian 계열 오버라이드
├── rocky/           # Rocky / AlmaLinux 오버라이드
├── rhel/            # RHEL / CentOS 오버라이드
├── rhel9/           # RHEL 9.x 버전 전용
└── rocky9/          # Rocky / Alma 9.x 버전 전용
```

### 로딩 우선순위 (뒤쪽이 앞을 덮어씀)

1. `common/` — 모든 OS에 적용되는 기본 룰
2. `rules/<family>/` — 계열 오버라이드 (ubuntu, debian, rocky, rhel)
3. `rules/<family><major>/` — 버전 오버라이드 (rhel9, rocky9)

동일 `id`가 여러 레이어에 있으면 **가장 구체적인 레이어**가 최종 적용됩니다.  
`applies_to`가 설정된 룰은 해당 OS/버전에서만 실행됩니다.

### 현재 OS별 오버라이드 예시

| 룰 ID | common | ubuntu/debian | rhel/rocky | rhel9/rocky9 |
|-------|--------|---------------|------------|--------------|
| AUTH-008 | pam 경로 (generic) | `common-password` | `system-auth` | — |
| AUTH-013 | faillock (generic) | — | — | `faillock.conf` |
| NET-001 | firewalld (`applies_to: rhel, rocky`) | 제외 | 실행 | 실행 |
| NET-002 | ufw (`applies_to: ubuntu, debian`) | 실행 | 제외 | 제외 |

## ID 체계

| 접두사 | 범위 | 룰 파일 |
|--------|------|---------|
| AUTH | 계정·인증 | `common/auth.yaml` |
| SSH | SSH 보안 | `common/ssh.yaml` |
| FILE | 파일·권한 | `common/file.yaml` |
| SYS | 커널·시스템 | `common/sys.yaml` |
| SRV | 서비스 | `common/srv.yaml` |
| NET | 네트워크 | `common/net.yaml` |
| LOG | 로깅 | `common/log.yaml` |
| PKG | 패키지 | `common/pkg.yaml` |
| CRON | Cron/at | `common/cron.yaml` |
| DB | 데이터베이스 | `common/db.yaml` |
| WEB | 웹/WAS | `common/web.yaml` |
| DOC | Docker | `common/docker.yaml` |
| K8S | Kubernetes | `common/k8s.yaml` |
| FIN | 금융권 특화 | `common/financial.yaml` |

## YAML 스키마

```yaml
- id: AUTH-099
  title: 점검 항목 제목
  module: account          # 프로파일 필터용 모듈
  severity: High           # High | Medium | Low | Info
  description: 점검 목적 설명
  remediation: |
    조치 방법 (여러 줄 가능)
  references:              # 선택: 기준 매핑
    cis: true
    kisa: true
    financial: false
  applies_to:              # 선택: 적용 대상 OS (미설정 시 전체)
    - ubuntu
    - debian
  command: "grep PermitRootLogin /etc/ssh/sshd_config"
  expect:
    contains: "no"
```

### 점검 방식

| 방식 | 조건 | 실행 주체 |
|------|------|----------|
| Python Scanner | `id`가 등록된 Scanner와 일치 | 전용 모듈 (`app/scanner/`) |
| Generic Command | `command` + `expect` 필드 | `GenericCommandScanner` |
| 수동 점검 | `manual: true` | 항상 `MANUAL` 반환 |

### expect 평가 키

| 키 | 설명 | 예시 |
|----|------|------|
| `exit_code` | 종료 코드 일치 | `exit_code: 0` |
| `contains` | 출력에 문자열 포함 | `contains: "active"` |
| `not_contains` | 출력에 문자열 미포함 | `not_contains: "telnet"` |
| `equals` | 출력 전체 일치 | `equals: "0"` |
| `regex` | 정규식 매칭 | `regex: "^644$"` |
| `file_exists` | 파일 존재 | `file_exists: "/etc/hosts.deny"` |
| `gt` / `ge` / `lt` / `le` | 출력 숫자 비교 | `ge: 8` |
| `all_of` | 모든 조건 AND | `all_of: [{ge: 1}, {le: 90}]` |
| `any_of` | 조건 중 하나 OR | `any_of: [{contains: "active"}, {equals: "inactive"}]` |

한 블록 안의 여러 키는 **AND**로 결합됩니다.

### 숫자 비교 예시 (AUTH-007~012)

```yaml
# 패스워드 최소 길이 8 이상
expect:
  ge: 8

# 패스워드 최대 사용 기간 1~90일
expect:
  all_of:
    - ge: 1
    - le: 90
```

## 룰 검증 및 디버깅

```bash
# 전체 룰 스키마 검증 (필수 필드, severity, expect 키, 실행 방법)
python main.py --validate-rules

# 프로파일/OS별 실행 대상 목록
python main.py --list-rules --profile enterprise --os rhel --os-version 9

# 단일 룰만 실행
python main.py --rule AUTH-001 --profile enterprise

# 스모크 테스트 (OS 감지, 레이어 병합, expect 평가)
python scripts/smoke_test.py
```

검증기: `app/core/validator.py` — 필수 필드, severity, expect 키, 실행 방법, 동일 레이어 내 중복 ID 검사.

## Python Scanner (재빌드 필요)

복잡한 설정 파싱이 필요한 항목은 전용 Scanner를 사용합니다.

| 룰 ID | Scanner | 설명 |
|-------|---------|------|
| AUTH-001 | `RootRemoteLoginScanner` | sshd_config PermitRootLogin 파싱 |
| SSH-003 | `SshProtocolScanner` | SSH Protocol 버전 |
| FILE-002 | `ShadowPermissionScanner` | /etc/shadow 권한 |
| SYS-002 | `IpForwardScanner` | net.ipv4.ip_forward |

추가 절차:

1. `app/scanner/<domain>/` 에 `BaseScanner` 상속 클래스 작성
2. `app/scanner/_bootstrap.py`에 import 등록
3. `rules/common/` 또는 OS별 YAML에 동일 `id` 정의
4. `bash scripts/build_linux.sh` 재빌드

## 커스텀 룰 추가 (재빌드 불필요)

바이너리 옆 외부 `rules/`가 내장 리소스보다 우선합니다.

```
/opt/sec_audit/
├── sec_audit
└── rules/
    ├── common/
    │   └── custom.yaml       # 전체 OS 공통
    └── rhel9/
        └── custom.yaml       # RHEL 9 전용 오버라이드
```

### 공통 룰 추가

```yaml
# rules/common/custom.yaml
- id: CUSTOM-001
  title: 사내 정책 — 테스트 계정 금지
  module: account
  severity: High
  command: "grep testuser /etc/passwd"
  expect:
    not_contains: "testuser"
  remediation: "userdel -r testuser"
```

### OS/버전 오버라이드

```yaml
# rules/rhel/auth.yaml — AUTH-008을 RHEL 전용 명령으로 덮어씀
- id: AUTH-008
  command: "grep pam_pwquality /etc/pam.d/system-auth"
  expect:
    regex: pam_pwquality

# rules/rhel9/auth.yaml — RHEL 9에서 AUTH-013만 교체
- id: AUTH-013
  command: "grep deny /etc/security/faillock.conf"
  expect:
    regex: deny
```

## 룰 재생성

`취약점정리.md` 기준 공통 룰을 일괄 재생성:

```bash
python scripts/generate_rules.py
```

출력: `rules/common/*.yaml` (14개 카테고리, 139개 항목)  
OS/버전 오버라이드(`rules/ubuntu/`, `rules/rhel9/` 등)는 별도 관리합니다.
