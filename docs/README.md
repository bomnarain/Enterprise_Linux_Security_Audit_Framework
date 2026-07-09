# 문서 목차

Enterprise Linux Security Audit Framework 관련 문서입니다.

| 문서 | 대상 | 내용 |
|------|------|------|
| [../README.md](../README.md) | 운영자 | 빠른 시작, CLI, 빌드·배포 |
| [checklist.md](checklist.md) | 보안 담당자 | CIS/KISA/금융권 점검 항목 전체 목록 (139개) |
| [rules.md](rules.md) | 개발자 | 룰 ID 체계, YAML 스키마, OS/버전 오버라이드 |
| [profiles.md](profiles.md) | 운영자 | 프로파일별 검사 범위 |
| [../Architecture.md](../Architecture.md) | 개발자 | 디렉터리 구조, 실행 흐름, 확장 가이드 |
| [../project.md](../project.md) | 기획·아키텍트 | 프로젝트 목표, 컴포넌트, 데이터 흐름 |

## 빠른 참조

```
점검 항목 확인     → docs/checklist.md
룰 추가/수정       → docs/rules.md
프로파일 선택      → docs/profiles.md
아키텍처 이해      → Architecture.md
```

## 룰셋 현황

| 항목 | 값 |
|------|-----|
| 공통 룰 수 | **139개** (`rules/common/`) |
| OS별 실행 수 | **138개** (계열별 `applies_to` 필터 적용 후) |
| OS 오버라이드 | `rules/{ubuntu,debian,rocky,rhel}/` |
| 버전 오버라이드 | `rules/{rhel9,rocky9}/` |
| ID 체계 | `AUTH-001`, `SSH-001`, `FILE-001` … |
| 재생성 스크립트 | `scripts/generate_rules.py` |
| 스키마 검증 | `python main.py --validate-rules` |
| 스모크 테스트 | `python scripts/smoke_test.py` |

## OS 지원

| 계열 | 감지 ID | 오버라이드 디렉터리 | 버전 디렉터리 |
|------|---------|-------------------|-------------|
| Ubuntu | `ubuntu` | `rules/ubuntu/` | — |
| Debian | `debian` | `rules/debian/` | — |
| Rocky / AlmaLinux | `rocky`, `almalinux` | `rules/rocky/` | `rules/rocky9/` |
| RHEL / CentOS | `rhel`, `centos` | `rules/rhel/` | `rules/rhel9/` |

OS 감지: `/etc/os-release`의 `ID` 정확 매칭 → `ID_LIKE` 토큰 매칭 순서.  
메이저 버전: `VERSION_ID`에서 추출 (예: `9.3` → `9`, `22.04` → `22`).
