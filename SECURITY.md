# Security Policy / 보안 정책

## English summary

- **Status.** Not KCMVP-validated, not submitted, no third-party audit. Do not treat this as a validated or audited module.
- **Supported version.** The latest commit on `main` only.
- **Reporting.** Use GitHub private vulnerability reporting: **Security** tab → **Report a vulnerability**. Do not open a public issue for a suspected vulnerability.
- **Response.** Best effort. No response or fix time is promised.
- **In scope.** The root crate `crypto-module` (default build) and its optional C ABI (`--features capi`).
- **Known limitations** are listed below and are not treated as new vulnerabilities.

---

## 1. 현재 상태

| 항목 | 상태 |
|---|---|
| KCMVP 검증 | 받지 않았다. 제출하지 않았다 |
| 제3자 감사 | 없다 |
| 릴리스 | 없다 |
| 지원 버전 | `main` 의 최신 커밋 |

## 2. 신고 방법

GitHub 비공개 취약점 신고를 사용한다: **Security** 탭 → **Report a vulnerability**.
취약점으로 의심되는 내용은 공개 이슈·PR 에 올리지 말 것. 처리는 최선 노력으로 하며 기한은 약속하지 않는다.

신고에 포함할 내용:

- 커밋 해시, 빌드 명령과 feature, `rustc --version`, OS·아키텍처
- 영향받는 서비스·함수 (`CryptoEngine` 메서드, `cm_*` 함수)
- 재현 절차 (기계어 수준 문제는 역어셈블 발췌나 `scripts/check_*.sh` 출력)
- 예상 영향과 전제 조건 (공격자 위치·권한)
- 실제 비밀키·개인정보는 넣지 말 것

## 3. 범위

대상:

- root crate `crypto-module` 의 기본 빌드 — `CryptoEngine` 서비스, 상태 게이트, 자가시험, DRBG·엔트로피, 비밀 소거, 무결성 시험
- `--features capi` 빌드의 C 함수 (`src/capi.rs`, `include/crypto_module.h`)

대상이 아닌 것 (일반 버그로 받는다):

- `--features kcavp` 빌드 — KCAVP 시험 도구. 단, 그 코드가 기본 빌드에 섞여 들어가는 경우는 대상이다.
- `crypto-module-pqc-pending/` — 경계 밖 crate. 단, root crate 가 이 crate 에 의존하게 되는 경우는 대상이다.
- 시험 코드와 `scripts/`
- 의존 crate 자체의 결함 — 해당 upstream 에 신고할 것

## 4. 알려진 한계

아래보다 더 나쁜 동작을 찾았다면 신고 대상이다.

| 한계 | 설명 |
|---|---|
| 무결성 시험은 손상 검출용 | HMAC 키가 소스에 있는 공개 상수이므로 의도적 변조를 막지 못한다 |
| 이미지 무결성 검사가 생략되는 경우 | 모듈이 자기 파일 위치를 찾지 못할 때, 비-Unix 빌드, 정적 링크에서 sidecar 가 없을 때 |
| 실행 시간 미측정 | 상수시간 성질은 기계어 모양(분기·색인 접근·표 부재)으로만 확인했다 |
| 전력·EM 분석, 결함 주입 | 보안 수준 1 에서 다루지 않는다 |
| swap·코어덤프 | 막지 않는다 (`mlock` 미사용). OS·운영자 책임 |
| 같은 프로세스의 다른 코드 | 위협 모델 밖 |
| GCM 사용량 | 키별 암호화 횟수를 세지 않는다. 한 키로 2³² 회 이하는 호출자 책임 |
| 키 래핑 | 블롭의 기밀성은 호출자가 제공한 KEK 의 보호 수준이 상한이다 |
| FFDH 개인키와 그룹 | `DhPrivateKey` 는 자신이 속한 그룹 (p, q, g) 을 기억하지 않는다. `dh_agree` 는 개인키가 [1, q-1] 범위인지만 확인하므로, 키를 만든 것과 같은 `DhParams` 를 넘기는 것은 호출자 책임이다 |
| C ABI | 거짓 길이 인자는 검출할 수 없다. 해제하지 않은 키 핸들은 소거되지 않는다 |
| 시험 환경 | Linux x86_64 · rustc 1.97.0 에서 시험했다. aarch64 는 교차 컴파일 산출물 검사만 했다 |
| 스택 사용량 | 하이브리드 키 생성은 약 80 KiB 스택을 쓴다 |
| SHA-3 / SHAKE | ML-KEM 의 내부 구성요소로 존재한다 (서비스로는 제공하지 않음) |
