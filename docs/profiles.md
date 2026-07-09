# 프로파일 가이드

프로파일은 서버 역할에 따라 실행할 점검 항목(모듈)을 필터링합니다.
정의 위치: `profiles/*.yml`

## 프로파일 목록

| 프로파일 | 설명 | 항목 수 (ubuntu) | 주요 모듈 |
|---------|------|-------------------|----------|
| `enterprise` | CIS/KISA/금융권 통합 전체 진단 | **138** | 전체 |
| `webserver` | 웹 서버 | 109 | account, web, network, … |
| `dbserver` | DB 서버 | 106 | account, database, network, … |
| `docker` | Docker 호스트 | 111 | account, container, network, … |
| `kubernetes` | K8s 노드 | 111 | account, container, cloud, … |

> 항목 수는 `applies_to` 필터 적용 후 기준이며, OS·버전에 따라 동일합니다.  
> 공통 룰 139개 중 계열별 전용 룰 1개(`NET-001` 또는 `NET-002`)가 제외됩니다.

## 모듈 매핑

| 모듈 | 점검 영역 | 룰 ID 접두사 |
|------|----------|-------------|
| `account` | 계정·인증 | AUTH-* |
| `network` | SSH, 방화벽, NTP | SSH-*, NET-* |
| `filesystem` | 파일·권한 | FILE-* |
| `kernel` | sysctl, 커널 | SYS-* |
| `service` | 레거시 서비스 | SRV-* |
| `log` | 로깅·감사 | LOG-* |
| `package` | 패치·패키지 | PKG-* |
| `cron` | cron/at | CRON-* |
| `database` | DB 보안 | DB-* |
| `web` | 웹/WAS | WEB-* |
| `container` | Docker, K8s | DOC-*, K8S-* |
| `cloud` | 클라우드 (확장) | — |
| `financial` | 금융권 특화 | FIN-* |

## 사용 예시

```bash
# 전체 진단
sudo ./sec_audit --profile enterprise --output html json md

# 웹 서버 역할
sudo ./sec_audit --profile webserver

# DB 서버 + Rocky Linux 9
sudo ./sec_audit --profile dbserver --os rocky --os-version 9

# 실행 대상 룰 미리 확인
python main.py --list-rules --profile enterprise --os rhel --os-version 9
```

## 커스텀 프로파일

바이너리 옆 `profiles/`에 YAML을 추가하면 재빌드 없이 적용됩니다.

```yaml
name: myserver
description: 사내 표준 진단
modules:
  - account
  - network
  - filesystem
  - kernel
# include_rules:   # 특정 ID만 실행 (선택)
#   - AUTH-001
#   - SSH-001
# exclude_rules:   # 제외할 ID (선택)
#   - FIN-001
```

### 필터 우선순위

1. `include_rules`가 있으면 해당 ID만 실행
2. `exclude_rules`에 있는 ID 제외
3. `modules`에 해당하는 모듈의 룰만 실행
4. `modules`가 비어 있으면 전체 룰 실행

룰 로딩(`common` → OS → 버전) 및 `applies_to` 필터는 프로파일 필터 **이전**에 적용됩니다.
