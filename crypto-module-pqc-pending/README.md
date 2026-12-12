# crypto-module-pqc-pending

> **⚠️ KCMVP boundary 외부 — 비검증대상 알고리즘 격리 crate**

본 crate 는 ML-KEM (FIPS 203, **3 parameter sets: 512 / 768 / 1024**) +
ML-DSA-65 (FIPS 204) 의 thin wrapper 를 담는다.
**현재 (2026-05) NCSC kcmvp.or.kr 검증대상 목록에 PQC 단독 사용 미등재** 이므로
본 모듈은 root crypto-module 의 cryptographic boundary **밖** 에 분리되어 있다.

(ML-KEM-768 만 NCSC "양자내성암호 하이브리드 키 설정" 카테고리의 내부 컴포넌트로
root crate 에 별도로 존재하나, 본 격리 crate 와는 독립 — 같은 upstream `ml-kem 0.3`
crate 를 각자 wrap. 격리 crate 는 비검증대상 단독 사용 + ML-DSA + liboqs interop 용도.)

## 격리 보증

- root `crypto-module/Cargo.toml` 는 본 crate 를 의존하지 않음 — `cargo build -p crypto-module` 결과물에 **본 crate 의 코드와 ML-DSA 코드는 0 byte** (`cargo tree -p crypto-module` 에 `ml-dsa`·본 crate 미등장). root 에 있는 PQC 코드는 하이브리드 키 설정 내부의 ML-KEM-768 (`pub(crate)`) 뿐이다.
- 본 crate 의 wrapper 는 `KcmvpDrbg` 같은 root 모듈 타입에 의존하지 않음 — 호출자가 외부에서 seed bytes 를 직접 주입.
- workspace member 로만 등록 → `cargo test --workspace` 시 함께 테스트 가능, KCMVP 제출 빌드는 root 만 패키징.

## 통합 시점

NCSC 가 ML-KEM/ML-DSA 를 kcmvp.or.kr 검증대상 목록에 추가하면:

1. root `crypto-module/Cargo.toml` 에 `crypto-module-pqc-pending = { path = "crypto-module-pqc-pending" }` 추가
2. root 에 `CryptoEngine::ml_dsa65_keygen/sign/verify` 같은 API 노출 (FSM 게이팅 + DRBG bridge) + POST KAT 등록
3. (하이브리드 키 설정 `CryptoEngine::hybrid_kex_*` 는 이미 root 에 있다 — root 자체의 ML-KEM-768 wrapper 를 쓰며 본 crate 와 무관)
4. 본 crate 를 `crypto-module-pqc/` 로 rename + 본 README 에 검증대상 등재 사실 명시

## API

> **주의 — 결정적 진입점.** `keygen_from_seed`, `encap_from_message`, `ml_dsa65_keygen_from_seed` 는 난수를 스스로 만들지 않는다. 호출자가 넘긴 `seed` / `m` / `ξ` 가 그대로 키와 공유 비밀을 결정한다. 이 값은 반드시 암호학적 난수 발생기 (예: OS CSPRNG) 에서 매번 새로 뽑아야 하고, 재사용하거나 예측 가능하면 보안이 전부 무너진다 (고정된 `m` 이면 공유 비밀을 누구나 계산할 수 있다). 아래 예제의 all-zero 값은 **자리표시일 뿐이며 실제로 쓰면 안 된다.** 본 crate 는 root crate 의 DRBG 에 접근할 수 없다 (`KcmvpDrbg` 는 공개 생성자가 없다).
>
> `ml_dsa65_sign` 은 결정적 서명 (FIPS 204 deterministic variant, rnd = 0) 이다. 같은 키 · 메시지 · context 는 항상 같은 서명을 낸다.

```rust
use crypto_module_pqc_pending::ml_kem::{mlkem512, mlkem768, mlkem1024, MlKemSharedSecret};
use crypto_module_pqc_pending::ml_dsa::*;

// ML-KEM-{512,768,1024} — 동일 API 표면 (sub-module 만 다름).
// 결정적 keygen — caller 가 64-byte seed (d ∥ z) 주입.
let seed = [0u8; 64]; // 자리표시 — 실제로는 CSPRNG 에서 뽑은 64 byte
let (dk, ek) = mlkem768::keygen_from_seed(&seed)?;     // 또는 mlkem512::, mlkem1024::

// 결정적 encap — caller 가 32-byte message 주입.
let m = [0u8; 32];    // 자리표시 — 실제로는 호출마다 CSPRNG 에서 새로 뽑은 32 byte
let (ct, ss_a) = mlkem768::encap_from_message(&ek, &m)?;
let ss_b = mlkem768::decap(&dk, &ct)?;
assert_eq!(ss_a, ss_b);

// Wire format 직렬화/역직렬화 (양방향).
let ek_bytes = mlkem768::ek_to_bytes(&ek);             // 1184 byte
let ek2 = mlkem768::ek_from_bytes(&ek_bytes)?;         // 의미 검증 (EncapsulationKey::new)
let ct_bytes = mlkem768::ct_to_bytes(&ct);             // 1088 byte
let ct2 = mlkem768::ct_from_bytes(&ct_bytes)?;

// ML-DSA-65 결정적 keygen — caller 가 32-byte seed (ξ) 주입.
let xi = [0u8; 32];   // 자리표시 — 실제로는 CSPRNG 에서 뽑은 32 byte
let (sk, vk) = ml_dsa65_keygen_from_seed(&xi)?;
let sig = ml_dsa65_sign(&sk, b"message", b"context")?;
assert!(ml_dsa65_verify(&vk, b"message", b"context", &sig));
```

### Parameter set 요약 (FIPS 203 §6)

| Sub-module | Security cat | ek byte | ct byte | dk byte | 용도 |
|---|---|---|---|---|---|
| `mlkem512`  | 1 (~128-bit) | 800  | 768  | 1632 | 저자원/저보안 |
| `mlkem768`  | 3 (~192-bit) | 1184 | 1088 | 2400 | **범용 권장** |
| `mlkem1024` | 5 (~256-bit) | 1568 | 1568 | 3168 | 고보안 |

## 검증

### Cross-check 인프라 (modular)

본 crate 는 **4 독립 외부 oracle** 과 cross-check 가능 — 각 oracle 별도 feature
flag 로 활성화. 미설치 환경에서도 기본 빌드/테스트 영향 없음.

| Oracle | Feature | 시스템 요구 | Tests | 검증 항목 |
|---|---|---|---|---|
| **NIST ACVP 공식 vectors** | `nist-acvp-vectors` | 없음 (JSON 임베드) | 5 PASS + 2 ignored | **Primary source** byte-exact: 9 keyGen + 9 encap + 9 ek validity = **27 ACVP cases** (wrapper 경유) + decapsulation 9 (implicit rejection 7 포함 — wrapper 가 expanded dk import 를 지원하지 않아 upstream `ml-kem` primitive 를 직접 호출) |
| **liboqs** (Open Quantum Safe, C) | `liboqs-interop` | `brew install liboqs cmake` | 9 PASS | 3 ML-KEM × 2 방향 + ML-DSA × 2 + meta. Wire format 양방향 호환 |
| **OpenSSL 3.4+ CLI** | `openssl-cli-interop` | `openssl ≥ 3.4` (PATH) | 7 | 3 ML-KEM × seed 추출 → encap/decap 일치 + self round-trip + meta 3. **OpenSSL 이 3.4 미만이거나 없으면 교차검증을 건너뛰고도 `passed` 로 집계된다** (stderr 의 skip 메시지 확인) — 제출 장비에서 3.4 이상으로 실행할 것 |
| **Python `cryptography`** | `python-oracle-interop` | Python `cryptography` ≥ 46 (PATH 의 `python3`) | 2 | ML-DSA-65, ML-KEM-768 / 1024. **oracle 이 없으면 건너뛰고도 `passed` 로 집계된다** (stderr 의 SKIP 메시지 확인). `XCHECK_REQUIRE_PQC_ORACLE=1` 이면 건너뛰지 않고 실패 |
| RustCrypto upstream (transitive) | (default) | 없음 | 53 lib tests + doc-test 4 | 자체 NIST ACVP test suite 통과한 ml-kem 0.3 wrap |

### 명령 모음

```bash
# 기본 — lib 단위 테스트 53 + doc-test 4 (외부 dep 없음)
cargo test -p crypto-module-pqc-pending

# 단일 oracle 활성화
cargo test -p crypto-module-pqc-pending --features nist-acvp-vectors    # primary source
cargo test -p crypto-module-pqc-pending --features liboqs-interop       # OQS C lib
cargo test -p crypto-module-pqc-pending --features openssl-cli-interop  # OpenSSL binary
cargo test -p crypto-module-pqc-pending --features python-oracle-interop # Python cryptography

# 모든 oracle 동시 (전체 cross-check) — liboqs, OpenSSL ≥ 3.4, Python cryptography ≥ 46 필요
cargo test -p crypto-module-pqc-pending --features all-cross-checks
```

### 모듈 구조 (재사용)

```
tests/
├── common/mod.rs              # 공유 utilities — hex parser, MlKemParam enum,
│                              #   our_keygen/encap/decap dispatch (param 무관 호출).
├── cross_check_liboqs.rs      # ⤴ feature: liboqs-interop
├── cross_check_nist_acvp.rs   # ⤴ feature: nist-acvp-vectors
├── cross_check_openssl_cli.rs # ⤴ feature: openssl-cli-interop
├── cross_check_python_openssl.rs # ⤴ feature: python-oracle-interop
└── vectors/                   # NIST ACVP curated subset (~370 KB)
    ├── ML-KEM-keyGen-curated.json     # 3 tests/group × 3 param = 9
    └── ML-KEM-encapDecap-curated.json # 3 tests/group × 12 group = 36
```

각 cross-check 파일은 **독립 integration test binary** (Rust 관행). 새 oracle
(예: AWS-LC, BoringSSL, HACL\*) 추가 시 같은 패턴 — `tests/cross_check_<name>.rs`
+ `[features]` 섹션 + `[[test]]` entry. `tests/common/mod.rs` 의 `our_keygen`/
`our_encap`/`our_decap` 로 wrapper 호출 통일.

### NIST ACVP 전체 archive 사용 (선택)

현재 임베드된 JSON 은 **각 testGroup 의 첫 3 tests** 만 curate. 전체 archive
검증 원하면:

```bash
# 1. NIST ACVP-Server repo 에서 internalProjection.json 다운로드
curl -L -o tests/vectors/ML-KEM-keyGen-curated.json \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
curl -L -o tests/vectors/ML-KEM-encapDecap-curated.json \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json

# 2. 동일 명령 재실행 (full archive: 75 keyGen + 75 encap + 60 keyCheck)
cargo test -p crypto-module-pqc-pending --features nist-acvp-vectors
```

## 표준

- **FIPS 203** (Module-Lattice-based KEM, 2024-08) — ML-KEM-512 / 768 / 1024
- **FIPS 204** (Module-Lattice-based Digital Signature, 2024-08) — ML-DSA-65
- **NCSC 가이드라인**: PQC 단독 사용 금지, ECDH ∥ ML-KEM → KBKDF 하이브리드 필수 — root crypto-module 의 우선순위 9 (`src/core/hybrid_kex.rs`) 에서 ML-KEM-768 만 별도 wrap 후 적용. 본 격리 crate 의 ML-KEM-{512,1024} 는 비검증대상 단독 사용 시나리오용.
