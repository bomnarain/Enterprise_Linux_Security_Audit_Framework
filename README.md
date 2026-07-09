# sec_audit — Enterprise Linux Security Audit Framework

리눅스 서버 보안 취약점을 자동 진단하고 HTML / Markdown / JSON 리포트를 생성하는 프레임워크입니다.

**Python 설치 없이**, **인터넷 연결 없이**, **단일 바이너리** 하나로 실행할 수 있습니다.

| 항목 | 지원 |
|------|------|
| OS | Debian, Ubuntu, Rocky, RHEL, AlmaLinux, CentOS |
| OS 버전 | 메이저 버전 인식 (RHEL 9, Ubuntu 22 등) + 버전별 룰 오버라이드 |
| 기준 | CIS, KISA, 금융권 점검항목 (**139개 공통 룰**, OS별 138개 실행) |
| 리포트 | HTML, Markdown, JSON |
| 배포 | PyInstaller 단일 실행 파일 (`sec_audit`) |

---

## 빠른 시작

```bash
chmod +x sec_audit
sudo ./sec_audit --profile enterprise --output html json md
```

리포트는 바이너리 옆 `output/` 디렉터리에 생성됩니다.

### 개발 환경 (소스 실행)

```bash
pip install -r requirements.txt
python main.py --profile enterprise --output html json md
```

---

## CLI 옵션

```
usage: sec_audit [--profile PROFILE] [--output {html,md,markdown,json} ...]
                 [--os {debian,rhel,rocky,ubuntu}]
                 [--os-version MAJOR] [--rule ID ...]
                 [--list-rules] [--validate-rules]
                 [--workers N] [--output-dir DIR] [--verbose] [--version]
```

| 옵션 | 설명 | 기본값 |
|------|------|--------|
| `--profile` | 진단 프로파일 | `webserver` |
| `--output` | 출력 형식 | `html` |
| `--os` | OS 강제 지정 | 자동 감지 |
| `--os-version` | OS 메이저 버전 (9, 22 등) | 자동 감지 |
| `--rule ID ...` | 지정 룰만 실행 | 전체 |
| `--list-rules` | 실행 대상 룰 목록 출력 | — |
| `--validate-rules` | 룰 YAML 스키마 검증 | — |
| `--workers` | 병렬 스캐너 수 | `4` |
| `--output-dir` | 리포트 출력 경로 | `./output` |
| `--verbose` | 디버그 로깅 | — |

### 사용 예시

```bash
# 전체 139개 항목 진단
sudo ./sec_audit --profile enterprise

# 웹 서버 역할
sudo ./sec_audit --profile webserver --output html json md

# DB 서버 + Rocky Linux 9
sudo ./sec_audit --profile dbserver --os rocky --os-version 9

# 룰 검증 / 목록 / 단일 실행
python main.py --validate-rules
python main.py --list-rules --profile enterprise --os ubuntu
python main.py --rule AUTH-001 SSH-003
```

---

## 프로파일

| 프로파일 | 설명 | 항목 수 (ubuntu) |
|---------|------|------------------|
| `enterprise` | CIS/KISA/금융권 통합 전체 | **138** |
| `webserver` | 웹 서버 | 109 |
| `dbserver` | DB 서버 | 106 |
| `docker` | Docker 호스트 | 111 |
| `kubernetes` | K8s 노드 | 111 |

상세: [docs/profiles.md](docs/profiles.md)

---

## 룰셋

139개 공통 룰은 `rules/common/`에, OS·버전별 오버라이드는 `rules/<family>/`, `rules/<family><major>/`에 관리됩니다.

```
rules/
├── common/     # 139개 공통 룰 (14 YAML)
├── ubuntu/     # Ubuntu 오버라이드 (AUTH-008 등)
├── debian/     # Debian 오버라이드
├── rocky/      # Rocky/Alma 오버라이드
├── rhel/       # RHEL/CentOS 오버라이드
├── rhel9/      # RHEL 9.x 전용 (AUTH-013 등)
└── rocky9/     # Rocky/Alma 9.x 전용
```

| 접두사 | 영역 | 파일 |
|--------|------|------|
| AUTH | 계정·인증 | `auth.yaml` |
| SSH | SSH 보안 | `ssh.yaml` |
| FILE | 파일·권한 | `file.yaml` |
| SYS | 커널·시스템 | `sys.yaml` |
| … | (14개 카테고리) | `rules/common/` |

전체 목록: [docs/checklist.md](docs/checklist.md)  
룰 작성: [docs/rules.md](docs/rules.md)

---

## 빌드

```bash
# Linux / CI
bash scripts/build_linux.sh

# Windows (Docker)
.\scripts\build_docker.ps1

# 오프라인 배포 패키지
bash scripts/package_deploy.sh
```

---

## 프로젝트 구조

```
├── app/
│   ├── core/           # 실행 엔진
│   ├── scanner/        # 진단 모듈 + GenericCommandScanner
│   ├── report/         # HTML / MD / JSON
│   └── util/           # 경로, OS 감지, 로깅
├── rules/
│   ├── common/         # 공통 룰 139개
│   ├── ubuntu/         # OS 계열 오버라이드
│   ├── debian/
│   ├── rocky/
│   ├── rhel/
│   ├── rhel9/          # 버전 오버라이드
│   └── rocky9/
├── profiles/           # enterprise, webserver, dbserver, ...
├── docs/               # 문서
├── scripts/            # 빌드·룰 생성·스모크 테스트
└── main.py
```

---

## 핵심 원칙

1. **Read-Only** — 진단 과정에서 시스템 상태를 변경하지 않습니다.
2. **Root 권한 권장** — shadow, sysctl 등 전체 점검을 위해 `sudo` 실행을 권장합니다.
3. **데이터 주도** — 룰·프로파일·설정은 YAML/JSON에서 로드합니다.
4. **오프라인** — 빌드 시 모든 리소스를 번들링하며, 런타임 인터넷 접속이 필요 없습니다.

---

## 문서

| 문서 | 내용 |
|------|------|
| [docs/README.md](docs/README.md) | 문서 목차 |
| [docs/checklist.md](docs/checklist.md) | 점검 항목 139개 전체 |
| [docs/rules.md](docs/rules.md) | 룰 ID 체계, YAML 작성 |
| [docs/profiles.md](docs/profiles.md) | 프로파일 가이드 |
| [Architecture.md](Architecture.md) | 아키텍처, 확장 가이드 |
| [project.md](project.md) | 프로젝트 목표, 컴포넌트 |

---

## 요구 사항

**대상 서버:** Linux, root 권장, Python 불필요  
**개발 환경:** Python 3.11+, `requirements.txt` / `requirements-build.txt`
