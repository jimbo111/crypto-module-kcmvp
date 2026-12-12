# crypto-module

KCMVP(국가용 암호모듈 검증) 제출을 목표로 개발 중인 Rust 암호모듈.

> **상태**: KCMVP 미제출 · 미검증. 독립 제3자 감사를 받지 않았다.

## English summary

A Rust cryptographic module written with the Korean KCMVP scheme as its target. **It has not been submitted to KCMVP, is not validated, and has had no independent third-party audit.**

- All services go through `CryptoEngine`. `power_on()` must pass the integrity test and the self-tests first; on failure the engine locks into an error state.
- Services: block ciphers AES / ARIA / LEA / SEED / HIGHT (ECB, CBC, CTR, OFB, CFB), AES-256-GCM, ARIA-GCM and SEED-GCM, KBKDF (HMAC-SHA-256, SP 800-108), ECDSA P-256 (RFC 6979), ECDH P-256 / P-224, FFDH 2048 / 3072, hybrid key establishment (ECDH P-256 + ML-KEM-768 → KBKDF), and private-key wrapping with AES-256-GCM.
- CTR_DRBG, SHA-2 and HMAC are internal components. There is no hashing, MAC or random-bytes service.
- Build and test: `cargo build --release --locked`, `cargo test --lib`, `cargo test --tests`. The optional C ABI (`--features capi`, `include/crypto_module.h`) needs an integrity sidecar file next to the shared library; see "사용" below for the commands.
- `--features kcavp` is a test-tool build that opens internal modules and bypasses the self-test gate. Do not use it as the module.
- Vulnerability reporting, scope and known limitations: [`SECURITY.md`](SECURITY.md). The rest of this README and most source comments are in Korean.

## 알고리즘

| 분류 | 알고리즘 |
|---|---|
| 블록암호 | AES, ARIA, LEA, SEED, HIGHT (ECB, CBC, CTR, OFB, CFB) |
| AEAD | AES-256-GCM, ARIA-GCM, SEED-GCM |
| 키 유도 | KBKDF (HMAC-SHA-256, SP 800-108) |
| 전자서명 | ECDSA P-256 (RFC 6979) |
| 키 합의 | ECDH P-256 / P-224, FFDH 2048 / 3072 |
| 하이브리드 키 설정 | ECDH P-256 + ML-KEM-768 → KBKDF |
| 키 래핑 | AES-256-GCM |

아래는 모듈 내부 구성요소다. `CryptoEngine` 메서드나 C 함수로 제공되지 않는다 (해시 · MAC · 난수 출력 서비스는 없다).

| 내부 구성요소 | 쓰이는 곳 |
|---|---|
| CTR_DRBG (SP 800-90A, AES-256) | 키 생성, GCM nonce |
| SHA-224/256/384/512 | HMAC, ECDSA, 자가시험 |
| HMAC-SHA-256 | KBKDF, ECDSA (RFC 6979), 무결성 시험 |
| HMAC-SHA-512 | 자가시험만 (서비스에서 쓰지 않음) |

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

공유 라이브러리로 로드되는 capi 빌드는 로드된 파일 옆에 무결성 sidecar (`<경로>.hmac`) 가 있어야 한다. sidecar 가 없으면 `cm_power_on()` 이 `INTEGRITY_SIDECAR_REQUIRED` 로, 라이브러리를 상대경로로 로드하면 `INTEGRITY_MODULE_PATH_RELATIVE` 로 실패하고, 엔진은 그 프로세스에서 오류 상태로 잠긴다.

```bash
cargo build --release --locked --features capi
# sidecar 를 쓰는 도구 integrity_stamp 는 kcavp feature 로만 빌드된다.
# 모듈 산출물과 섞이지 않도록 target 디렉터리를 따로 둔다. kcavp 는 이 도구에만 필요하다.
cargo build --release --locked --features kcavp --bin integrity_stamp --target-dir target/tools
target/tools/release/integrity_stamp "$PWD/target/release/libcrypto_module.so"   # macOS: .dylib
```

sidecar 는 로더가 실제로 연 경로 옆에서 찾는다. 심볼릭 링크로 설치했다면 링크 경로 옆에, 파일 이름을 바꿨다면 `<새 이름>.hmac` 로 두어야 한다. 라이브러리 파일을 다시 빌드하거나 수정하면 sidecar 도 다시 만들어야 한다.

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

## 라이선스

[MIT](LICENSE)
