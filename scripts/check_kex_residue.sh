#!/usr/bin/env bash
# 하이브리드 KEX / ML-KEM 래퍼의 "죽은 스택 프레임 소거" 구조 회귀 검사 — 컴파일된 기계어 수준.
#
# 배경 (2026-12 5차): upstream ml-kem 과 컴파일러가 만든 임시 영역이 공유 비밀·세션 키·
# 복호 키 사본을 죽은 프레임에 남긴다 (소스에 대응하는 로컬이 없어 zeroize 로 닿을 수 없다).
# 그래서 비밀을 다루는 본문은 인라인 금지 `*_inner` 에서 실행하고, 래퍼가 그 반환 직후
# `scrub_dead_stack` 으로 같은 깊이의 스택을 0 으로 덮는다. 이 구조는 두 조건에 의존한다.
#   (1) 래퍼가 반환값 자리 포인터를 그대로 넘긴다 — 래퍼 프레임에 결과 사본이 없다.
#   (2) `scrub_dead_stack` 이 실제로 SCRUB_BYTES 만큼 memset 한다.
# 둘 다 소스로는 보이지 않고 인라인·코드 생성 단위 분할에 따라 바뀐다.
#
# 검사 항목 (래퍼 6 개: hybrid_kex 3 + ml_kem 3)
#   (a) 래퍼와 그 `*_inner` 심볼이 따로 존재한다 (인라인되어 사라지면 FAIL).
#   (b) 래퍼 본문에 `*_inner` 호출 → `scrub_dead_stack` 호출이 이 순서로 있다.
#   (c) 래퍼 본문에 스택 프레임 할당(`sub $..,%rsp`), memcpy, xmm 이동이 없다.
#   (d) `scrub_dead_stack` 이 src/core/ml_kem.rs 의 SCRUB_BYTES 와 같은 길이로 memset 을 부른다.
#   (e) 소거 범위 ≥ 소거 대상 경로의 **정적 최악 스택 깊이** + 여유 MIN_MARGIN (2026-12 6차).
#       scripts/stack_depth.py 가 이 crate 의 rlib · 의존 rlib · std rlib 의 disassembly 로 호출
#       그래프를 만들어, 래퍼가 소거 직전에 부르는 `*_inner` 6 개 각각에 대해
#       max_경로 Σ(프레임 + push + 반환 주소 8) 을 계산한다. 풀지 못한 호출 대상·간접 호출·
#       재귀·동적 스택 할당이 경로에 있으면 0 으로 치지 않고 FAIL 한다. 깊이·소거 범위·여유를
#       출력한다. 모델과 가정(libc 허용치, 패닉 경로, vtable 표)은 그 파일 머리말 참조.
#       실측 대조 (rustc 1.97.0 · ml-kem 0.3.0): 정적 최악 40200 byte (hybrid keygen),
#       소거 범위 49168 byte, 여유 8968 byte. 공개 API 로 스택을 칠해 잰 최고 수위와 264 byte
#       이내로 일치 (정적 ≥ 실측).
#       MIN_MARGIN 4096 byte: 정적 값이 이미 상한이므로 여유는 모델 밖의 것 — 전역 할당자를
#       바꾼 경우의 내부 프레임, 지연 바인딩으로 링크한 경우의 레지스터 저장 영역 — 을 위한 것.
#
#   (f) **`--features capi` rlib** 에 대한 (e) 의 두 번째 실행 (2026-12 7차). 키 래핑
#       (`CryptoEngine::wrap_private_key` / `unwrap_private_key`) 의 본문은 제네릭이라 기본 feature
#       rlib 에는 인스턴스가 없다 — 그 경로가 실제로 컴파일되는 것은 C ABI 빌드뿐이고, 그것이
#       공유 모듈로 납품되는 빌드다. 그 rlib 에서 소거 대상 진입점은 14 개: 위 6 개 +
#       `wrap_inner::<K>` 4 개 + `unwrap_inner::<K>` 4 개 (K = ECDH P-256 / P-224 비밀키, FFDH
#       비밀키, 하이브리드 키쌍). 8 개 이름이 모두 진입점으로 잡혀야 하고 (인라인되거나 소거
#       호출이 사라지면 FAIL), 14 개 모두 소거 범위 ≥ 깊이 + MIN_MARGIN 이어야 한다.
#       이 빌드에서는 컴파일러가 GOT 항목 (memcpy, __rust_dealloc, Arc::drop_slow) 을 레지스터에
#       올려 두고 `call *%reg` / `jmp *%reg` 로 부른다. stack_depth.py 가 데이터 흐름으로
#       대상을 정한다 — 정하지 못한 간접 호출은 0 으로 치지 않고 FAIL 이다.
#       실측 (rustc 1.97.0): 최악 34888 byte (하이브리드 unwrap), 최소 여유 14280 byte.
#       capi rlib 은 `$CARGO_TARGET_DIR/capi-check` 에 따로 빌드한다 (check_capi.sh 와 공유 —
#       기본 feature 산출물을 덮어쓰지 않는다).
#
# 이 스크립트가 **검사하지 않는 것** (OK 가 아래 항목의 부재를 뜻하지 않는다):
#   - (a)~(d) 의 래퍼 구조 검사는 기본 feature rlib 만 본다. capi rlib 은 (f) 의 깊이·진입점만.
#   - 래퍼를 부르는 쪽(`CryptoEngine`, 응용) 프레임의 사본, 레지스터 잔류값.
#   - 패닉/unwind 로 빠져나간 경우 (소거 호출 자체가 실행되지 않는다).
#   - x86_64 이외 타깃, debug·다른 opt-level·LTO 빌드, cdylib 이미지 (release rlib 오브젝트만 본다).
#   - 신호 처리기가 같은 스택에 남기는 것, libc 내부 프레임 (비밀이 실리지 않는다고 가정).
#   - (e) 는 정적 상한이다 — 소거된 뒤 실제로 0 인지는 실행 측정(스택 스캐너)으로만 확인된다.
#
# 사용: ./scripts/check_kex_residue.sh
#   환경변수 KEX_ASM 에 `objdump -dr -C --no-show-raw-insn` 결과 파일을 주면 빌드를 생략한다.
#   그때 (e) 는 KEX_RLIB (+ KEX_DEPS = 의존 rlib 디렉터리) 를 함께 주어야 실행된다. 둘 다 없이
#   구조 검사만 하려면 KEX_SKIP_MARGIN=1 을 명시할 것 (없으면 FAIL — 조용히 건너뛰지 않는다).
#   (f) 는 빌드 모드에서 항상 실행된다. KEX_ASM 모드에서는 KEX_CAPI_RLIB (+ KEX_CAPI_DEPS) 를
#   주어야 실행되고, 없으면 KEX_SKIP_CAPI=1 을 명시해야 한다 (없으면 FAIL).
# 종료코드 0 = 클린, 1 = 회귀 감지 또는 검사 불가. 툴체인이 바뀌면 반드시 재실행할 것.

set -uo pipefail
cd "$(dirname "$0")/.." 2>/dev/null || true

TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT

if [ "$(uname -m)" != "x86_64" ]; then
  echo "FAIL: x86_64 전용 검사 ($(uname -m) 에서는 검사 불가)"; exit 1
fi

MIN_MARGIN=4096   # (e) 소거 범위 − 정적 최악 깊이 의 하한 (byte)

if [ -n "${KEX_ASM:-}" ]; then
  ASM="$KEX_ASM"
  [ -s "$ASM" ] || { echo "FAIL: 지정한 disassembly 파일 없음"; exit 1; }
  LIB="${KEX_RLIB:-}"
  DEPS="${KEX_DEPS:-}"
  CAPI_LIB="${KEX_CAPI_RLIB:-}"
  CAPI_DEPS="${KEX_CAPI_DEPS:-}"
else
  TDIR="${CARGO_TARGET_DIR:-target}"
  LIB="$TDIR/release/libcrypto_module.rlib"
  DEPS="$TDIR/release/deps"
  echo "[*] release 빌드 (기본 feature) ..."
  cargo build --release --lib --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }
  ASM="$TMPD/default.asm"
  objdump -dr -C --no-show-raw-insn "$LIB" 2>/dev/null > "$ASM"
  [ -s "$ASM" ] || { echo "FAIL: objdump 출력 없음 ($LIB)"; exit 1; }
  # (f) 용 capi rlib — 별도 target 디렉터리 (기본 feature 산출물을 덮지 않는다).
  CAPI_LIB="$TDIR/capi-check/release/libcrypto_module.rlib"
  CAPI_DEPS="$TDIR/capi-check/release/deps"
  echo "[*] release 빌드 (--features capi, $TDIR/capi-check) ..."
  CARGO_TARGET_DIR="$TDIR/capi-check" cargo build --release --lib --features capi --quiet 2>/dev/null \
    || { echo "빌드 실패 (--features capi)"; exit 1; }
fi

fail=0
bad()  { echo "FAIL: $*"; fail=1; }
good() { echo "[OK] $*"; }

# 심볼 본문 추출: $1 = 헤더에 들어 있어야 하는 고정 문자열. 첫 번째 일치만.
sym_body() {
  awk -v pat="$1" '
    /^[0-9a-f]+ <.*>:$/ { if (f) exit; f = (index($0, pat) > 0) }
    f { print }' "$ASM"
}

# $1 = 표시 이름, $2 = 래퍼 심볼, $3 = inner 심볼, $4 = inner 이름 (재배치 줄 매칭용)
check_wrapper() {
  local name="$1" body="$TMPD/w.asm" inner="$TMPD/i.asm"
  sym_body "$2" > "$body"
  sym_body "$3" > "$inner"
  [ -s "$body" ]  || { bad "$name: 래퍼 심볼 없음"; return; }
  [ -s "$inner" ] || { bad "$name: $4 심볼 없음 (인라인됨?)"; return; }

  local li ls
  li=$(grep -n "R_X86_64_.*$4" "$body" | head -1 | cut -d: -f1)
  ls=$(grep -n "R_X86_64_.*scrub_dead_stack" "$body" | head -1 | cut -d: -f1)
  if [ -z "$li" ] || [ -z "$ls" ]; then
    bad "$name: $4 또는 scrub_dead_stack 호출 없음"; return
  fi
  [ "$li" -lt "$ls" ] || { bad "$name: scrub_dead_stack 이 $4 보다 먼저 호출됨"; return; }

  if grep -Eq 'sub +\$0x[0-9a-f]+,%rsp' "$body"; then
    bad "$name: 래퍼가 스택 프레임을 잡는다 (반환값 임시 사본 의심)"; return
  fi
  if grep -Eq 'memcpy|%xmm[0-9]+' "$body"; then
    bad "$name: 래퍼 본문에 memcpy / xmm 이동이 있다 (반환값을 복사함)"; return
  fi
  good "$name: $4 → scrub_dead_stack, 래퍼 프레임 없음"
}

check_wrapper "hybrid responder_keygen_with_drbg" \
  "<crypto_module::core::hybrid_kex::responder_keygen_with_drbg>:" \
  "<crypto_module::core::hybrid_kex::responder_keygen_inner>:" "responder_keygen_inner"
check_wrapper "hybrid initiator_encapsulate" \
  "<crypto_module::core::hybrid_kex::initiator_encapsulate>:" \
  "<crypto_module::core::hybrid_kex::initiator_encapsulate_inner>:" "initiator_encapsulate_inner"
check_wrapper "hybrid responder_decapsulate" \
  "<crypto_module::core::hybrid_kex::responder_decapsulate>:" \
  "<crypto_module::core::hybrid_kex::responder_decapsulate_inner>:" "responder_decapsulate_inner"
check_wrapper "ml_kem768_keygen_from_seed" \
  "<crypto_module::core::ml_kem::ml_kem768_keygen_from_seed>:" \
  "<crypto_module::core::ml_kem::keygen_from_seed_inner>:" "keygen_from_seed_inner"
check_wrapper "ml_kem768_encap_from_message" \
  "<crypto_module::core::ml_kem::ml_kem768_encap_from_message>:" \
  "<crypto_module::core::ml_kem::encap_from_message_inner>:" "encap_from_message_inner"
check_wrapper "ml_kem768_decap" \
  "<crypto_module::core::ml_kem::ml_kem768_decap>:" \
  "<crypto_module::core::ml_kem::decap_inner>:" "decap_inner"

# (d) scrub_dead_stack — 소스의 SCRUB_BYTES 와 같은 길이의 memset.
want=$(sed -n 's/^const SCRUB_BYTES: usize = 0x\([0-9A-Fa-f]*\);.*/\1/p' src/core/ml_kem.rs | tr 'A-F' 'a-f' | sed 's/^0*//')
sym_body "<crypto_module::core::ml_kem::scrub_dead_stack>:" > "$TMPD/s.asm"
if [ -z "$want" ]; then
  bad "scrub_dead_stack: src/core/ml_kem.rs 에서 SCRUB_BYTES 를 찾지 못함"
elif [ ! -s "$TMPD/s.asm" ]; then
  bad "scrub_dead_stack: 심볼 없음 (인라인됨?)"
elif ! grep -q 'R_X86_64_.*memset' "$TMPD/s.asm"; then
  bad "scrub_dead_stack: memset 호출 없음 (소거가 제거됨?)"
elif ! grep -Eq "mov +\\\$0x$want,%e(dx|si)" "$TMPD/s.asm"; then
  bad "scrub_dead_stack: memset 길이가 SCRUB_BYTES (0x$want) 와 다름"
else
  good "scrub_dead_stack: memset(buf, 0, 0x$want)"
fi

# (e) 소거 범위 ≥ 정적 최악 스택 깊이 + MIN_MARGIN.
margin_note=""
if [ -z "$LIB" ]; then
  if [ "${KEX_SKIP_MARGIN:-}" = "1" ]; then
    echo "[--] 스택 깊이 여유 검사 생략 (KEX_SKIP_MARGIN=1)"
    margin_note=" (구조만 — 스택 깊이 여유는 검사하지 않음)"
  else
    bad "스택 깊이 여유 검사 불가: KEX_ASM 모드에서는 KEX_RLIB 를 주거나 KEX_SKIP_MARGIN=1 을 명시할 것"
  fi
elif [ ! -s "$LIB" ]; then
  bad "스택 깊이 여유 검사 불가: rlib 없음 ($LIB)"
elif [ -n "$DEPS" ] && [ ! -d "$DEPS" ]; then
  bad "스택 깊이 여유 검사 불가: 의존 rlib 디렉터리 없음 ($DEPS)"
elif ! command -v python3 >/dev/null 2>&1; then
  bad "스택 깊이 여유 검사 불가: python3 없음"
else
  echo "[*] 정적 최악 스택 깊이 (scripts/stack_depth.py) ..."
  # 경로 안에서 불리는 ECDH 쪽 소거 함수(p256::scrub_dead_stack)도 0 만 남긴다
  # (check_ct_scalar_mul.sh (8) 이 확인) — 프레임 전체가 아니라 push 만 센다.
  python3 -B scripts/stack_depth.py \
      --rlib "$LIB" ${DEPS:+--deps-dir "$DEPS"} \
      --scrub "crypto_module::core::ml_kem::scrub_dead_stack" \
      --zero-writer "crypto_module::core::ecdsa::p256::scrub_dead_stack" \
      --expect-entries 6 --min-margin "$MIN_MARGIN" > "$TMPD/depth.txt" 2>&1
  rc=$?
  sed 's/^/    /' "$TMPD/depth.txt"
  if [ "$rc" -ne 0 ] || ! grep -q '^최악 깊이 ' "$TMPD/depth.txt"; then
    bad "소거 범위가 정적 최악 스택 깊이 + ${MIN_MARGIN} byte 를 덮지 못하거나 깊이를 계산하지 못함"
  else
    good "$(grep '^최악 깊이 ' "$TMPD/depth.txt")"
  fi
fi

# (f) capi rlib — 키 래핑 경로가 실제로 컴파일되는 빌드의 소거 여유.
CAPI_ENTRIES=14
CAPI_WRAP_ENTRIES='wrap_private_key::wrap_inner::<crypto_module::core::ecdh::EcdhP256PrivateKey>
wrap_private_key::wrap_inner::<crypto_module::core::ecdh_p224::EcdhP224PrivateKey>
wrap_private_key::wrap_inner::<crypto_module::core::dh::DhPrivateKey>
wrap_private_key::wrap_inner::<crypto_module::core::hybrid_kex::HybridResponderKeyPair>
unwrap_private_key::unwrap_inner::<crypto_module::core::ecdh::EcdhP256PrivateKey>
unwrap_private_key::unwrap_inner::<crypto_module::core::ecdh_p224::EcdhP224PrivateKey>
unwrap_private_key::unwrap_inner::<crypto_module::core::dh::DhPrivateKey>
unwrap_private_key::unwrap_inner::<crypto_module::core::hybrid_kex::HybridResponderKeyPair>'
if [ -z "${CAPI_LIB:-}" ]; then
  if [ "${KEX_SKIP_CAPI:-}" = "1" ]; then
    echo "[--] capi rlib 의 스택 깊이 여유 검사 생략 (KEX_SKIP_CAPI=1)"
    margin_note="${margin_note} (capi 빌드의 키 래핑 경로는 검사하지 않음)"
  else
    bad "capi rlib 검사 불가: KEX_ASM 모드에서는 KEX_CAPI_RLIB 를 주거나 KEX_SKIP_CAPI=1 을 명시할 것"
  fi
elif [ ! -s "$CAPI_LIB" ]; then
  bad "capi rlib 검사 불가: rlib 없음 ($CAPI_LIB)"
elif [ -n "$CAPI_DEPS" ] && [ ! -d "$CAPI_DEPS" ]; then
  bad "capi rlib 검사 불가: 의존 rlib 디렉터리 없음 ($CAPI_DEPS)"
elif ! command -v python3 >/dev/null 2>&1; then
  bad "capi rlib 검사 불가: python3 없음"
elif [ "$(nm -g --defined-only "$CAPI_LIB" 2>/dev/null | grep -c ' cm_')" -eq 0 ]; then   # grep -q 는 pipefail 과 충돌 (SIGPIPE)
  bad "capi rlib 검사 불가: $CAPI_LIB 에 cm_ 심볼이 없다 (--features capi 빌드가 아님)"
else
  echo "[*] 정적 최악 스택 깊이 — --features capi rlib (키 래핑 경로 포함) ..."
  python3 -B scripts/stack_depth.py \
      --rlib "$CAPI_LIB" ${CAPI_DEPS:+--deps-dir "$CAPI_DEPS"} \
      --scrub "crypto_module::core::ml_kem::scrub_dead_stack" \
      --zero-writer "crypto_module::core::ecdsa::p256::scrub_dead_stack" \
      --expect-entries "$CAPI_ENTRIES" --min-margin "$MIN_MARGIN" > "$TMPD/depth_capi.txt" 2>&1
  rc=$?
  sed 's/^/    /' "$TMPD/depth_capi.txt"
  missing=0
  while IFS= read -r entry; do
    grep -qF "::$entry " "$TMPD/depth_capi.txt" || { bad "capi: 소거 대상 진입점에 $entry 가 없다 (인라인됨? 소거 호출이 사라짐?)"; missing=1; }
  done <<< "$CAPI_WRAP_ENTRIES"
  if [ "$rc" -ne 0 ] || ! grep -q '^최악 깊이 ' "$TMPD/depth_capi.txt"; then
    bad "capi: 소거 범위가 정적 최악 스택 깊이 + ${MIN_MARGIN} byte 를 덮지 못하거나 깊이를 계산하지 못함"
  elif [ "$missing" -eq 0 ]; then
    good "capi (진입점 ${CAPI_ENTRIES} 개, 키 래핑 8 개 포함): $(grep '^최악 깊이 ' "$TMPD/depth_capi.txt")"
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "결과: FAIL — disassembly 로 래퍼가 결과를 자기 프레임에 두는지부터 확인하라"
  echo "      (src/core/ml_kem.rs 의 scrub_dead_stack 주석 참조). 여유 부족이면 SCRUB_BYTES 를"
  echo "      정적 최악 깊이 + 여유 이상으로 올릴 것 — 스택 사용량보다 소거가 먼저다."
  exit 1
fi
echo "결과: OK${margin_note}"
