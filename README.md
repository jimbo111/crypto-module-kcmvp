# crypto-module

KCMVP(국가용 암호모듈 검증) 제출을 목표로 개발 중인 Rust 암호모듈.

> **상태**: KCMVP 미제출 · 미검증. 독립 제3자 감사를 받지 않았다. 라이선스가 부여되지 않았다 (모든 권리 보유).

## 알고리즘

| 분류 | 알고리즘 |
|---|---|
| 블록암호 | AES, ARIA, LEA, SEED, HIGHT (ECB, CBC, CTR, OFB, CFB) |
| AEAD | AES-256-GCM, ARIA-GCM, SEED-GCM |
| 난수발생기 | CTR_DRBG (SP 800-90A) |
| 해시 / MAC | SHA-224/256/384/512, HMAC |
| 키 유도 | KBKDF (HMAC-SHA-256, SP 800-108) |
| 전자서명 | ECDSA P-256 (RFC 6979) |
| 키 합의 | ECDH P-256 / P-224, FFDH 2048 / 3072 |
| 하이브리드 키 설정 | ECDH P-256 + ML-KEM-768 → KBKDF |
| 키 래핑 | AES-256-GCM |

ML-KEM-768 은 하이브리드 키 설정 안에서만 쓰이며 단독으로 노출되지 않는다.
ML-DSA-65 는 검증대상이 아니므로 별도 crate `crypto-module-pqc-pending/` 에 있고, 본 모듈은 이 crate 에 의존하지 않는다.

## 사용

모든 서비스는 `CryptoEngine` 을 통해 제공된다. `power_on()` 이 무결성 시험과 자가시험을 통과해야 서비스가 열리고, 실패하면 엔진은 오류 상태로 잠긴다.

```rust
use crypto_module::CryptoEngine;

let engine = CryptoEngine::new();
engine.power_on()?;
```

C 에서 쓰려면 `--features capi` 로 빌드한다 (`include/crypto_module.h`).

## 빌드 · 시험

```bash
cargo build --release --locked
cargo test --lib
cargo test --tests
cargo test -p crypto-module-pqc-pending
```

`--features kcavp` 는 KCAVP 시험 러너용 도구 빌드다. 내부 모듈을 공개하고 자가시험 게이트를 거치지 않으므로 모듈로 쓰면 안 된다.

`scripts/check_*.sh` 는 release 산출물을 역어셈블해 상수시간 성질과 비밀 소거를 확인한다 (x86_64 Linux).

## 구성

```
src/core/      암호 알고리즘
src/rng/       엔트로피원, CTR_DRBG
src/fsm/       모듈 상태
src/kcavp/     KCAVP 시험 러너 (kcavp feature)
src/capi.rs    C ABI (capi feature)
include/       C 헤더
tests/         통합 시험
scripts/       기계어 검사, 교차검증
```

## 보안

취약점은 [`SECURITY.md`](SECURITY.md) 의 절차로 비공개 보고한다. 의존 crate 와 참고한 외부 자료는 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
