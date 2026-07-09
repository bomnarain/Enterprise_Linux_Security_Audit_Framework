# Architecture

## 디렉터리 구조

```
├── app/
│   ├── core/
│   │   ├── controller.py      # 파이프라인 오케스트레이션, list/validate
│   │   ├── executor.py        # 병렬 스캐너 실행 (ThreadPoolExecutor)
│   │   ├── registry.py        # 스캐너 자동 탐색·등록
│   │   ├── loader.py          # 3단계 룰 로드 + applies_to 필터
│   │   ├── profile.py         # 프로파일 기반 룰 필터링
│   │   ├── validator.py       # 룰 YAML 스키마 검증
│   │   └── result.py          # Result, AuditReport 데이터 모델
│   │
│   ├── scanner/
│   │   ├── base.py            # BaseScanner 추상 클래스
│   │   ├── generic_command.py # YAML command/expect + manual + 숫자 비교
│   │   ├── _bootstrap.py      # PyInstaller frozen 빌드용 eager import
│   │   ├── account/           # AUTH-001 (전용 Scanner)
│   │   ├── filesystem/        # FILE-002 (전용 Scanner)
│   │   ├── network/           # SSH-003 (전용 Scanner)
│   │   └── kernel/            # SYS-002 (전용 Scanner)
│   │   # SRV/PKG/DB/DOC/K8S/FIN/NET 등은 GenericCommandScanner가 YAML로 처리
│   │
│   ├── report/
│   │   ├── html.py            # Jinja2 HTML 리포트
│   │   ├── markdown.py        # Markdown 리포트
│   │   └── json_report.py     # JSON API Export
│   │
│   ├── template/
│   │   └── report.html.j2
│   │
│   └── util/
│       ├── paths.py           # dev / frozen 경로 해석
│       ├── os_detect.py       # OS family + major version 감지
│       ├── privilege.py       # root 권한 확인·경고
│       └── logging_config.py
│
├── rules/
│   ├── common/                # 공통 룰 139개 (14 YAML, 리스트 형태)
│   ├── ubuntu/                # OS 계열 오버라이드
│   ├── debian/
│   ├── rocky/
│   ├── rhel/
│   ├── rhel9/                 # 버전 오버라이드
│   └── rocky9/
│
├── profiles/
│   ├── enterprise.yml
│   ├── webserver.yml
│   ├── dbserver.yml
│   ├── docker.yml
│   └── kubernetes.yml
│
├── docs/
├── scripts/
│   ├── build_linux.sh
│   ├── build_docker.ps1
│   ├── package_deploy.sh
│   ├── generate_rules.py      # common 룰 일괄 생성
│   └── smoke_test.py          # OS 감지·레이어·expect 테스트
│
├── main.py
├── sec_audit.spec
└── config.yaml
```

---

## 배포 모델 (단일 바이너리)

```
/opt/sec_audit/
├── sec_audit              # 단일 실행 파일
├── rules/                 # [선택] 외부 룰 — 재빌드 없이 추가
│   ├── common/
│   │   └── custom.yaml
│   └── rhel9/
│       └── custom.yaml
├── profiles/              # [선택] 외부 프로파일
├── output/                # 리포트 (자동 생성)
└── logs/                  # audit.log (자동 생성)
```

### 경로 해석 우선순위 (`app/util/paths.py`)

| 리소스 | 1순위 (외부) | 2순위 (내장) |
|--------|-------------|-------------|
| rules | `<binary_dir>/rules/` | `_MEIPASS/rules/` |
| profiles | `<binary_dir>/profiles/` | `_MEIPASS/profiles/` |
| output / logs | `<binary_dir>/` | — |

---

## 실행 흐름

```
main.py / sec_audit
    │
    ├─ parse_args()              --validate-rules / --list-rules / --rule
    ├─ setup_logging()
    ├─ warn_if_not_root()
    │
    └─ AuditController
         ├─ initialize()
         │    └─ ScannerRegistry.discover()   (4개 전용 Scanner)
         │
         └─ run()
              ├─ detect_os_family() + detect_os_major_version()
              ├─ RuleLoader.load_rules_for_os(family, version)
              │    ├─ rules/common/            (139개)
              │    ├─ rules/<family>/          (계열 오버라이드)
              │    ├─ rules/<family><major>/   (버전 오버라이드)
              │    └─ applies_to 필터
              ├─ ProfileManager.resolve_rules()
              ├─ --rule 필터 (선택)
              ├─ ParallelExecutor.execute()
              │    ├─ Python Scanner     (AUTH-001, SSH-003, FILE-002, SYS-002)
              │    ├─ GenericCommand     (command + expect)
              │    └─ Manual             (manual: true)
              └─ Reporters.generate()
```

---

## OS 감지 (`app/util/os_detect.py`)

`/etc/os-release` 파싱 후 다음 순서로 분류:

1. `ID` 필드 **정확 매칭** (`ubuntu` → ubuntu, `almalinux` → rocky)
2. `ID_LIKE` 토큰 매칭 (`rhel fedora` → rhel)
3. 미감지 시 `ubuntu` 기본값

메이저 버전: `VERSION_ID`에서 추출 (`9.3` → `9`, `22.04` → `22`)

| OS | family | 감지 ID | 오버라이드 | 버전 오버라이드 |
|----|--------|---------|-----------|---------------|
| Ubuntu | ubuntu | ubuntu | `rules/ubuntu/` | — |
| Debian | debian | debian | `rules/debian/` | — |
| Rocky Linux | rocky | rocky | `rules/rocky/` | `rules/rocky9/` |
| AlmaLinux | rocky | almalinux | `rules/rocky/` | `rules/rocky9/` |
| RHEL | rhel | rhel | `rules/rhel/` | `rules/rhel9/` |
| CentOS | rhel | centos | `rules/rhel/` | — |

---

## 룰 로딩 (`app/core/loader.py`)

`RuleLoader.load_rules_for_os(family, version)`:

1. `rules/common/` — 139개 기본
2. `rules/<family>/` — 계열 오버라이드 (동일 id 덮어씀)
3. `rules/<family><major>/` — 버전 오버라이드 (예: `rhel9/`)
4. `applies_to` 필터 — 대상 OS가 아니면 제외

결과: OS별 **138개** 실행 (계열 전용 룰 1개 제외)

---

## 스캐너 등록

| 방식 | 조건 | 예시 |
|------|------|------|
| Python Scanner | `rule_id`가 Registry에 등록 | AUTH-001, SSH-003 |
| Generic Command | `command` + `expect` | SSH-001, AUTH-003 |
| Manual | `manual: true` | AUTH-004, FIN-001 |

`__generic__` 등 추상 rule_id는 Registry에 등록되지 않습니다.

### expect 평가 키

| 키 | 설명 |
|----|------|
| `exit_code` | 종료 코드 일치 |
| `contains` / `not_contains` | 출력 문자열 |
| `equals` | 출력 전체 일치 |
| `regex` | 정규식 매칭 |
| `file_exists` | 파일 존재 |
| `gt` / `ge` / `lt` / `le` | 출력 숫자 비교 |
| `all_of` / `any_of` | 조건 AND / OR 조합 |

---

## 확장 가이드

### YAML 룰 추가 (재빌드 불필요)

```yaml
# rules/common/custom.yaml
- id: CUSTOM-001
  title: 사내 정책 점검
  module: account
  severity: High
  command: "grep testuser /etc/passwd"
  expect:
    not_contains: "testuser"
  remediation: "userdel -r testuser"
```

검증: `python main.py --validate-rules`

### Python Scanner 추가 (재빌드 필요)

1. `app/scanner/<domain>/` — `BaseScanner` 상속, `rule_id` 정의
2. `app/scanner/_bootstrap.py` import 추가
3. `rules/common/` YAML에 동일 `id`
4. `bash scripts/build_linux.sh`

상세: [docs/rules.md](docs/rules.md)
