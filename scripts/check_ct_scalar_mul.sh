#!/usr/bin/env bash
# 상수시간 회귀 검사 (S-4) — **컴파일된 기계어** 수준.
#
# 배경: `ct_table_select` (src/core/ecdsa/p256/scalar_mul.rs) 는 소스상 분기 없는
# 16-항목 OR-누적이지만, 컴파일러 배리어가 없으면 LLVM 이 `w ∈ [0,15]` 를 증명하고
# **`&table[w]` 직접 색인 로드 + 16-way `cmp/je` dispatch** 로 재작성한다.
# 그러면 ECDSA nonce k / ECDH 비밀 스칼라 d 의 4 비트가 윈도우마다 캐시·분기예측
# 측면채널로 새어, 서명 수십 개로 격자 공격에 의한 개인키 복원이 가능하다.
#
# 이 결함은 **소스 리뷰나 단위 테스트로는 보이지 않는다** — 오직 disassembly 로만
# 드러난다. 따라서 컴파일러/최적화 옵션을 올릴 때마다 본 스크립트를 돌려야 한다.
#
# 사용: ./scripts/check_ct_scalar_mul.sh
# 종료코드 0 = 클린, 1 = 측면채널 회귀 감지 **또는 검사 불가** (fail-closed).
#
# 가드 자체의 회귀 시험 (셸 테스트 하네스가 없어 수동 실행):
#   버릴 사본에서 field.rs::sub_p_if_ge 의 black_box 를 지우고
#   `CARGO_TARGET_DIR=<다른 디렉터리> ./scripts/check_ct_scalar_mul.sh` → 반드시 exit 1.
#   깨끗한 트리에서는 CARGO_TARGET_DIR 설정 여부와 무관하게 exit 0.
#   (8) 죽은 스택 소거 검사: p256/mod.rs 의 SCRUB_WORDS 를 1024 로 줄이거나 to_affine 의
#   `scrub_dead_stack()` 호출을 지우면 → 반드시 exit 1 (2026-12 5차에 둘 다 확인).
#   (9) ECDH/Engine 래퍼: ecdh.rs `key_agreement` 의 `scrub_dead_stack()` 호출을 지우거나
#   `key_agreement_inner` 의 `#[inline(never)]` 를 지우면 → 반드시 exit 1.

set -uo pipefail
cd "$(dirname "$0")/.."

# 교차 컴파일 대상이 지정되면 산출물이 <triple>/release 로 옮겨가고 아래 x86-64
# 매처가 맞지 않을 수 있다 — 검사하지 않고 OK 를 내느니 거부한다.
if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  echo "FAIL: CARGO_BUILD_TARGET=${CARGO_BUILD_TARGET} 설정됨 — 본 가드는 호스트 빌드만 검사한다."
  exit 1
fi

# 아래 분기 매처는 전부 x86-64 AT&T 문법 (`jcc`, `lea (%rX,%rX,2)`, `cmp $0x10,%r`) 이다.
# 다른 아키텍처(aarch64 의 `b.eq`/`cbz`/`tbz` 등)에서는 심볼은 찾아도 분기 수가 전부 0 으로
# 세어져 모든 검사가 공허하게 통과한다 — 검증할 수 없는 호스트에서는 거부한다.
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
case "$HOST" in
  x86_64-*) ;;
  *) echo "FAIL: 호스트 '${HOST}' 는 본 가드가 검증할 수 없는 아키텍처 (x86_64 전용 매처)."
     exit 1 ;;
esac

echo "[*] release 빌드 (opt-level=3) ..."
cargo build --release --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }

# 검사 대상 rlib 은 **cargo 가 실제로 빌드하는 위치**에서 찾는다. 예전에는
# `target/release/...` 를 하드코딩해, CARGO_TARGET_DIR (또는 cargo config 의
# build.target-dir) 가 설정된 환경에서는 방금 빌드한 코드가 아니라 ./target 에 남은
# 옛 rlib 을 disassemble 하고 OK 를 냈다 (배리어를 지운 트리에서도 OK).
TD="$(cargo metadata --format-version 1 --no-deps 2>/dev/null \
      | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
[ -n "$TD" ] || { echo "FAIL: cargo metadata 에서 target_directory 를 얻지 못함"; exit 1; }

LIB="$TD/release/libcrypto_module.rlib"
[ -f "$LIB" ] || { echo "FAIL: 산출물 없음: $LIB"; exit 1; }

# 산출물이 소스보다 오래됐으면 (= 방금 빌드가 이 파일을 갱신하지 않았으면) 거부.
STALE="$(find src build.rs Cargo.toml -newer "$LIB" \( -name '*.rs' -o -name Cargo.toml \) | head -1)"
[ -z "$STALE" ] || { echo "FAIL: 오래된 rlib — ${STALE} 가 ${LIB} 보다 새롭다"; exit 1; }
echo "[*] 검사 대상: $LIB"

ASM="$(mktemp)"; ALL="$(mktemp)"; REL="$(mktemp)"
trap 'rm -f "$ASM" "$ALL" "$REL"' EXIT

# 전체를 **demangle(-C)** 해서 한 번만 덤프 — 심볼 매칭이 rustc 의 mangling 방식
# (legacy `17h..E` / v0 `_RNv..`) 에 의존하지 않도록 한다. rustc 1.97 에서 v0 가
# 기본이 되며 mangled 이름 매칭이 깨졌었다.
objdump -d -C --no-show-raw-insn "$LIB" 2>/dev/null > "$ALL"
[ -s "$ALL" ] || { echo "FAIL: objdump 출력 없음 (objdump 부재?)"; exit 1; }

# 심볼 본문 추출: $1 = 심볼 헤더 라인에 대한 awk 정규식.
sym_body() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/{f=($0 ~ pat)} f{print}' "$ALL"; }
SFX='(::h[0-9a-f]+)?(\\.llvm\\.[0-9]+)?>:$'

sym_body "p256::scalar_mul::scalar_mul_body${SFX}" > "$ASM"

if [ ! -s "$ASM" ]; then
  echo "FAIL: scalar_mul 심볼을 찾지 못함 (심볼명 변경? objdump 부재?)"
  exit 1
fi

fail=0

# (1) 비밀 색인 주소 계산 — `lea (%rX,%rX,2),%rax` + `shl $0x5` = 96*w = &table[w].
#     (JacPoint = 3 × [u64;4] = 96 byte)
if grep -qE 'lea +\(%r[a-z0-9]+,%r[a-z0-9]+,2\),%r' "$ASM" \
   && grep -qE 'shl +\$0x5,%e' "$ASM"; then
  echo "FAIL: 비밀 색인 주소 계산(&table[w]) 패턴 발견 — 상수시간 붕괴"
  fail=1
fi

# (2) 16-way 비밀 의존 분기 dispatch (cmp \$0xN, %edx + je 연쇄).
n_cmp=$(grep -cE 'cmp +\$0x[0-9a-f]+,%e[a-z]x' "$ASM" || true)
if [ "$n_cmp" -ge 8 ]; then
  echo "FAIL: 비밀 의존 분기 dispatch 로 보이는 cmp 연쇄 ${n_cmp} 개 발견"
  fail=1
fi

# (3) 분기 총량 — 정상(배리어 적용) 시에는 루프 제어 몇 개만 남는다.
n_br=$(grep -cE '^\s+[0-9a-f]+:\s+(je|jne|jb|ja|jbe|jae) ' "$ASM" || true)
if [ "$n_br" -gt 12 ]; then
  echo "FAIL: scalar_mul 분기 ${n_br} 개 — 배리어 유실 의심 (정상 범위: 루프 제어 수 개)"
  fail=1
fi

# (4) 16-항목 전수 스캔 루프가 실제로 남아있는지 (cmp \$0x10 + jne). 못 찾으면 FAIL —
#     ct_table_select 가 scalar_mul 밖으로 분리(outline)되었거나 루프가 펼쳐진 것이고,
#     그 경우 (1)~(3) 은 테이블 스캔이 없는 본문을 검사한 셈이라 의미가 없다.
if ! grep -qE 'cmp +\$0x10,%r' "$ASM"; then
  echo "FAIL: scalar_mul 에서 16-항목 스캔 루프(cmp \$0x10)를 찾지 못함 — ct_table_select 가"
  echo "      별도 심볼로 분리되었거나 루프가 펼쳐졌을 수 있다. disassembly 를 수동으로 재측정하고"
  echo "      본 스크립트의 검사 대상을 갱신하라."
  fail=1
fi

# 심볼 본문에서 조건 분기(jmp 제외 모든 jcc)를 센다. 심볼을 못 찾으면 FAIL —
# 검사하지 않고 OK 를 내는 일이 없도록 한다 (2026-11 리뷰: 가드 사각지대).
count_jcc() { # $1 = 심볼 헤더 정규식
  local P; P="$(mktemp)"
  sym_body "$1" > "$P"
  if [ ! -s "$P" ]; then rm -f "$P"; echo "MISSING"; return; fi
  grep -E '^\s+[0-9a-f]+:\s+j[a-z]+ ' "$P" | grep -cvE '\sjmp ' || true
  rm -f "$P"
}

# (5) 점 산술(add/double) 도 분기 없이 컴파일되어야 한다 — 조건부 감산 마스크가
#     분기로 되돌아가면 비밀 의존 점 좌표에 대한 측면채널이 생긴다.
# (6) 스칼라 산술(mod n) — sub_n_if_ge 의 마스크가 분기로 되돌아가면 ECDSA 서명의
#     d·r, z+d·r, k^-1 경로가 비밀 의존 분기를 탄다 (2026-11 리뷰 HIGH).
#     sc_mul 은 Barrett 곱 루프 제어 분기 1 개만 허용.
check_sym() { # $1 = 표시명, $2 = 정규식, $3 = 허용 분기 수
  local nb; nb="$(count_jcc "$2")"
  if [ "$nb" = "MISSING" ]; then
    echo "FAIL: ${1} 심볼을 찾지 못함 — 검사 불가 (심볼명 변경/인라인?)"
    fail=1
  elif [ "$nb" -gt "$3" ]; then
    echo "FAIL: ${1} 에 조건 분기 ${nb} 개 (허용 ${3}) — black_box 배리어 유실 의심"
    fail=1
  else
    echo "[OK] ${1} 조건 분기 ${nb} 개 (허용 ${3})"
  fi
}
# (0) 양성 대조 — 매처가 실제로 조건 분기를 **찾을 수 있는지** 먼저 확인한다.
#     scalar_mul (윈도우 루프) 과 sc_inv (공개 지수 n-2 의 square-and-multiply) 는
#     반드시 조건 분기를 가진다. 여기서 0 이 나오면 objdump 출력 형식 변화 등으로
#     매처가 깨진 것이므로, 아래의 "분기 0 개" 판정은 아무 의미가 없다.
check_min() { # $1 = 표시명, $2 = 정규식, $3 = 최소 분기 수
  local nb; nb="$(count_jcc "$2")"
  if [ "$nb" = "MISSING" ]; then
    echo "FAIL: ${1} 심볼을 찾지 못함 — 양성 대조 불가 (심볼명 변경/인라인?)"
    fail=1
  elif [ "$nb" -lt "$3" ]; then
    echo "FAIL: ${1} 에서 조건 분기 ${nb} 개 (최소 ${3}) — 분기 매처가 동작하지 않는다"
    fail=1
  else
    echo "[OK] 양성 대조: ${1} 조건 분기 ${nb} 개 (최소 ${3})"
  fi
}
#     (2026-12 5차: 두 함수 모두 본문이 `scalar_mul_body` / `sc_pow` 로 분리되었다 —
#      `scalar_mul` / `sc_inv` 는 본문 호출 뒤 죽은 스택을 소거하는 래퍼, 아래 (8).
#      위 (1)~(4) 도 `scalar_mul_body` 를 검사한다.)
check_min "scalar_mul_body"        "p256::scalar_mul::scalar_mul_body${SFX}" 1
check_min "scalar::sc_pow (sc_inv)" "p256::scalar::sc_pow${SFX}" 1

check_sym "JacPoint::double" "JacPoint>?::double${SFX}" 0
check_sym "JacPoint::add"    "JacPoint>?::add${SFX}" 0
check_sym "scalar::sc_add"   "p256::scalar::sc_add${SFX}" 0
check_sym "scalar::sc_mul"   "p256::scalar::sc_mul${SFX}" 1
# (6b) 배리어가 실제로 놓이는 본문들. fe_mul 은 add/double 에 인라인되지 않는 독립
#      심볼로, Solinas 감산의 reduce_once / fe_add / fe_sub (sub_p_if_ge 마스크) 를 모두
#      담는다. sc_from_bytes_be_reduce 는 sub_n_if_ge 를 인라인한다. sign_deterministic
#      에는 인라인된 스칼라 산술 사본이 들어가며, 남는 분기는 공개 판정 3 개뿐이다
#      (r==0, s==0, sign-then-verify 결과).
#      (sc_inv / to_affine 은 검사하지 않는다 — 분기가 공개 지수 n-2 / p-2 에 대한 것.)
check_sym "field::fe_mul"    "p256::field::fe_mul${SFX}" 0
check_sym "scalar::sc_from_bytes_be_reduce" "p256::scalar::sc_from_bytes_be_reduce${SFX}" 0
#      2026-12 5차: 서명 본문은 `sign_inner` 로 옮겨졌다 (`sign_deterministic` 은 본문 호출 뒤
#      죽은 스택을 소거하는 얇은 래퍼 — 아래 (8)). 허용 3 → 4: 늘어난 1 개는
#      `generate_k_p256_sha256` 의 `Result` 태그 검사 (`cmpl $0x1,..; jne`) 다. RFC 6979 의
#      `.expect()` 패닉(= 소거 없는 unwind)을 오류 전파로 바꾸며 생겼고, 태그는 HMAC 키 길이
#      검사(상수 32 byte)에만 좌우된다 — 비밀과 무관한 공개 판정.
check_sym "ecdsa::sign_inner" "EcdsaP256KeyPair>?::sign_inner${SFX}" 4
check_sym "ecdsa::sign_deterministic (래퍼)" "EcdsaP256KeyPair>?::sign_deterministic${SFX}" 0
# (7) GHASH 곱셈 — 피연산자가 GHASH 부분키 H 와 누적값이므로 비트 마스크 선택이
#     분기로 컴파일되면 안 된다. 128 라운드 루프 제어 분기 1 개만 허용.
check_sym "aes::gf128_mul_u128" "aes::gf128_mul_u128${SFX}" 1
# PKCS#7 unpad (AES/ARIA/SEED/LEA CBC 복호 공용): 범위 검사와 누적 diff 가 하나의 black_box
# 값으로 합쳐져 **실패 원인별 분기가 갈라지지 않아야** 한다 (2026-12 AES-R4-02 — 수정 전 4 개).
# 허용 3 = 길이 검사 2 (공개) + 최종 유효성 1.
check_sym "aes::pkcs7_unpad_constant_time" "aes::pkcs7_unpad_constant_time${SFX}" 3
# (8) AES 키 스케줄 SubWord (S10) — 불 회로. 입력이 라운드키 워드이므로 조건 분기 0 개.
#     추가로 (a) 표 조회로 되돌아가지 않았는지 (rip 상대 주소·call 없음), (b) 키 의존
#     32 비트 중간값이 이 함수의 스택에 spill 되지 않는지 본다. 스택 접근은 black_box 가
#     쓰는 **64 비트 포인터 슬롯** (mov/lea + 64 비트 레지스터) 만 허용한다 — 선 값은
#     호출자(key_expand)가 소거하는 작업 버퍼에만 있어야 한다.
check_sym "aes::sub_word_ct" "aes::sub_word_ct${SFX}" 0
SW="$(mktemp)"
sym_body "aes::sub_word_ct${SFX}" > "$SW"
R64='%r(ax|bx|cx|dx|si|di|bp|[0-9]+)'
n_tab=$(grep -cE '\(%rip\)|\scall ' "$SW" || true)
n_spill=$(grep -E '\(%rsp\)' "$SW" \
  | grep -cvE "^\s+[0-9a-f]+:\s+(mov|lea)\s+(${R64},-?0x[0-9a-f]+\(%rsp\)|-?0x[0-9a-f]+\(%rsp\),${R64})\s*$" || true)
rm -f "$SW"
if [ "$n_tab" -ne 0 ]; then
  echo "FAIL: aes::sub_word_ct 에 rip 상대 접근/call ${n_tab} 개 — 표 조회로 되돌아갔는지 확인"
  fail=1
elif [ "$n_spill" -ne 0 ]; then
  echo "FAIL: aes::sub_word_ct 에 스택 spill ${n_spill} 개 — 키 의존 중간값이 소거되지 않는 스택에 남는다"
  fail=1
else
  echo "[OK] aes::sub_word_ct 표 조회 0 개, 스택 spill 0 개"
fi

# (8) 죽은 스택 소거 (2026-12 5차 — ECDSA 잔류 비밀).
#     피호출자 프레임(fe_mul/add/double/sc_mul/HMAC …)과 컴파일러 spill 슬롯은 소스에서
#     이름으로 소거할 수 없다. `p256::scrub_dead_stack` 이 호출자 프레임 아래를 고정 길이로
#     덮는다. 검사:
#       (8a) 심볼이 독립 함수로 남아 있고 (인라인되면 소거 위치가 호출자 프레임 안으로
#            옮겨가 아무것도 덮지 못한다) 프레임 크기를 읽을 수 있다.
#       (8b) 비밀을 다루는 진입점마다 **`ret` 앞에** 그 호출이 있다.
#       (8c) 소거 길이 ≥ 덮어야 할 호출 사슬 깊이의 상한. 상한 = ECDSA 경로에 들어가는
#            모든 심볼의 프레임 합 (재귀가 없으므로 어떤 사슬도 이 합을 넘지 못한다).
#     검사하지 않는 것: 레지스터 잔류값, 래퍼 자신의 프레임. ECDSA 밖의 호출자는 (9).
objdump -dr -C --no-show-raw-insn "$LIB" 2>/dev/null > "$REL"
rel_body() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/{f=($0 ~ pat)} f{print}' "$REL"; }
# 한 심볼의 프레임 바이트 수 m = `sub/add $N,%rsp` 와 probe 루프 `lea -N(%rsp),%r11` 의 최댓값.
# (큰 프레임은 `sub $0x1000,%rsp` 를 페이지마다 되풀이하므로 합이 아니라 에필로그의
#  `add $N,%rsp` 로 전체 크기를 읽는다.)  mawk 호환 — strtonum / \s 를 쓰지 않는다.
frame_awk='
  function hex(s,   i, c, v) { v = 0; s = tolower(s)
    for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); if (c == 0) break; v = v * 16 + c - 1 }
    return v }
  /(sub|add) +\$0x[0-9a-f]+,%rsp/ { s=$0; sub(/.*\$0x/,"",s); v=hex(s); if (v > m) m = v }
  /lea +-0x[0-9a-f]+\(%rsp\),%r11/ { s=$0; sub(/.*lea +-0x/,"",s); v=hex(s); if (v > m) m = v }'
SCRUB_BODY="$(rel_body "p256::scrub_dead_stack${SFX}")"
scrub_bytes=0
if [ -z "$SCRUB_BODY" ]; then
  echo "FAIL: p256::scrub_dead_stack 심볼을 찾지 못함 — 죽은 스택 소거가 없거나 인라인되었다"
  fail=1
else
  scrub_bytes=$(printf '%s\n' "$SCRUB_BODY" | awk "$frame_awk"' END { print m+0 }')
  n_wipe=$(printf '%s\n' "$SCRUB_BODY" | grep -cE 'movq? +\$0x0,' || true)
  if [ "$scrub_bytes" -lt 4096 ] || [ "$n_wipe" -lt 1 ]; then
    echo "FAIL: scrub_dead_stack 의 프레임(${scrub_bytes} byte)/0 저장(${n_wipe} 개)을 읽지 못함 — disassembly 확인"
    fail=1
  else
    echo "[OK] scrub_dead_stack 프레임 ${scrub_bytes} byte"
  fi
fi
check_scrub_call() { # $1 = 표시명, $2 = 심볼 정규식
  local B; B="$(rel_body "$2")"
  if [ -z "$B" ]; then
    echo "FAIL: ${1} 심볼을 찾지 못함 — 스택 소거 호출 검사 불가"; fail=1; return
  fi
  # `ret` 앞에 scrub_dead_stack 재배치가 있어야 한다 (unwind 정리 블록은 ret 뒤에 놓인다).
  if printf '%s\n' "$B" | awk '/R_X86_64_[A-Z0-9]+[ \t].*scrub_dead_stack/{c=1} /^[ \t]+[0-9a-f]+:[ \t]+ret/{if(c)ok=1} END{exit ok?0:1}'; then
    echo "[OK] ${1} 가 반환 전에 scrub_dead_stack 호출"
  else
    echo "FAIL: ${1} 에 반환 전 scrub_dead_stack 호출이 없음"; fail=1
  fi
}
check_scrub_call "ecdsa::sign_deterministic" "EcdsaP256KeyPair>?::sign_deterministic${SFX}"
check_scrub_call "ecdsa::from_private_be"    "EcdsaP256KeyPair>?::from_private_be${SFX}"
check_scrub_call "JacPoint::to_affine"       "JacPoint>?::to_affine${SFX}"
check_scrub_call "scalar_mul"                "p256::scalar_mul::scalar_mul${SFX}"
check_scrub_call "scalar::sc_inv"            "p256::scalar::sc_inv${SFX}"
check_scrub_call "rfc6979::generate_k"       "rfc6979::generate_k_p256_sha256${SFX}"
depth_out=$(awk '
  /^[0-9a-f]+ <.*>:$/ {
    f = ($0 ~ /core::ecdsa::/ || $0 ~ /core::mac::(hmac_sha256|.*HmacSha256)/ || $0 ~ /core::hash::(sha256|.*Sha256)/) && ($0 !~ /scrub_dead_stack/)
    n += m; m = 0
    if (f) { n += 8; nsym++ }
    next }
  !f { next }
  /^[ \t]+[0-9a-f]+:[ \t]+push / { n += 8 }'"$frame_awk"'
  END { print n+m, nsym+0 }' "$ALL")
depth_bound="${depth_out% *}"; depth_syms="${depth_out#* }"
if [ "$depth_syms" -lt 10 ]; then
  echo "FAIL: 프레임 합 계산 대상 심볼 ${depth_syms} 개 — 매처가 동작하지 않는다"; fail=1
elif [ "$scrub_bytes" -lt "$depth_bound" ]; then
  echo "FAIL: scrub_dead_stack ${scrub_bytes} byte < ECDSA 경로 프레임 합 상한 ${depth_bound} byte"
  echo "      — p256/mod.rs 의 SCRUB_WORDS 를 늘려라."
  fail=1
else
  echo "[OK] 소거 길이 ${scrub_bytes} byte ≥ ECDSA 경로 프레임 합 상한 ${depth_bound} byte (${depth_syms} 심볼)"
fi

# (9) ECDH P-256 / P-224 · Engine keygen/서명 래퍼의 죽은 스택 소거 (2026-12 5차 2파).
#     (8) 은 ECDSA 와 공용 산술만 본다. ECDH 자신의 프레임 — 개인 스칼라 사본, 합의점
#     좌표, PCT 임시값, upstream `p224`/`primeorder` 의 이름 없는 임시값 — 은 인라인 금지
#     `*_inner` 에 가두고 래퍼가 같은 깊이에서 `p256::scrub_dead_stack` 을 부른다.
#       (9a) 래퍼·inner 심볼이 둘 다 남아 있고, 래퍼가 inner → scrub 순서로 부른 뒤 반환한다.
#       (9b) 비밀을 반환하는 래퍼는 자기 스택 프레임이 없다 (sub %rsp / xmm / memcpy 없음)
#            — 있으면 반환값(개인키·공유비밀)이 덮이지 않는 래퍼 프레임을 거친다.
#       (9c) 소거 길이 ≥ ECDH 경로 프레임 합 상한 (ecdh, ecdh_p224, p224/primeorder/
#            elliptic_curve 인스턴스, P-256 산술). keygen 의 DRBG 프레임은 합에 넣지 않는다
#            (실측 깊이는 src/core/ecdh.rs 머리말).
#     검사하지 않는 것: 레지스터 잔류값, Engine 을 거치지 않는 kcavp 러너의 자체 프레임.
check_scrub_wrapper() { # $1 = 표시명, $2 = 래퍼 심볼 정규식, $3 = inner 심볼 (demangle 된 전체 경로), $4 = noframe|frame
  local B; B="$(rel_body "$2")"
  if [ -z "$B" ]; then
    echo "FAIL: ${1} 래퍼 심볼을 찾지 못함 — 스택 소거 검사 불가"; fail=1; return
  fi
  if ! awk -v pat="<$3>:" '/^[0-9a-f]+ <.*>:$/ && index($0, pat) > 0 { ok = 1 } END { exit ok ? 0 : 1 }' "$REL"; then
    echo "FAIL: ${1} 의 본문 심볼 ${3} 을 찾지 못함 (인라인됨?) — 소거가 그 프레임을 덮지 못한다"; fail=1; return
  fi
  # 지역 심볼의 재배치는 demangle 되지 않은 섹션 이름(`.text._RNv…<len><이름>`)으로 찍힌다
  # → 경로가 아니라 마지막 이름 조각으로 맞춘다 (래퍼 본문의 호출은 둘뿐이다).
  if ! printf '%s\n' "$B" | awk -v inner="${3##*::}" '
      /R_X86_64_[A-Z0-9]+[ \t]/ && index($0, inner) > 0 && !s { i = 1 }
      /R_X86_64_[A-Z0-9]+[ \t].*scrub_dead_stack/ { if (i) s = 1 }
      /^[ \t]+[0-9a-f]+:[ \t]+ret/ { if (s) ok = 1 }
      END { exit ok ? 0 : 1 }'; then
    echo "FAIL: ${1} 가 ${3} → scrub_dead_stack → ret 순서가 아님"; fail=1; return
  fi
  if [ "$4" = noframe ]; then
    if printf '%s\n' "$B" | grep -Eq 'sub +\$0x[0-9a-f]+,%rsp|memcpy|%xmm[0-9]+'; then
      echo "FAIL: ${1} 래퍼가 스택 프레임/xmm/memcpy 를 쓴다 — 반환값이 덮이지 않는 사본을 거친다"; fail=1; return
    fi
  fi
  echo "[OK] ${1}: ${3##*::} → scrub_dead_stack → ret (${4})"
}
E256='crypto_module::core::ecdh::EcdhP256'
E224='crypto_module::core::ecdh_p224::EcdhP224'
ENG='crypto_module::CryptoEngine'
check_scrub_wrapper "ecdh P-256 from_be_bytes"      "ecdh::EcdhP256PrivateKey>?::from_be_bytes${SFX}"      "<${E256}PrivateKey>::from_be_bytes_inner"      noframe
check_scrub_wrapper "ecdh P-256 public_key"         "ecdh::EcdhP256PrivateKey>?::public_key${SFX}"         "<${E256}PrivateKey>::public_key_inner"         noframe
check_scrub_wrapper "ecdh P-256 generate_with_drbg" "ecdh::EcdhP256PrivateKey>?::generate_with_drbg${SFX}" "<${E256}PrivateKey>::generate_inner"           noframe
check_scrub_wrapper "ecdh P-256 key_agreement"      "ecdh::EcdhP256>?::key_agreement${SFX}"                "<${E256}>::key_agreement_inner"                noframe
check_scrub_wrapper "ecdh P-224 from_be_bytes"      "ecdh_p224::EcdhP224PrivateKey>?::from_be_bytes${SFX}"      "<${E224}PrivateKey>::from_be_bytes_inner" noframe
check_scrub_wrapper "ecdh P-224 public_key"         "ecdh_p224::EcdhP224PrivateKey>?::public_key${SFX}"         "<${E224}PrivateKey>::public_key_inner"    noframe
check_scrub_wrapper "ecdh P-224 generate_with_drbg" "ecdh_p224::EcdhP224PrivateKey>?::generate_with_drbg${SFX}" "<${E224}PrivateKey>::generate_inner"      noframe
check_scrub_wrapper "ecdh P-224 key_agreement"      "ecdh_p224::EcdhP224>?::key_agreement${SFX}"                "<${E224}>::key_agreement_inner"           noframe
check_scrub_wrapper "Engine ecdh_p256_keygen" "<${ENG}>::ecdh_p256_keygen${SFX}" "<${ENG}>::ecdh_p256_keygen::keygen_inner" noframe
check_scrub_wrapper "Engine ecdh_p224_keygen" "<${ENG}>::ecdh_p224_keygen${SFX}" "<${ENG}>::ecdh_p224_keygen::keygen_inner" noframe
check_scrub_wrapper "Engine ecdsa_p256_sign"  "<${ENG}>::ecdsa_p256_sign${SFX}"  "<${ENG}>::ecdsa_p256_sign::sign_inner"    noframe
ecdh_out=$(awk '
  /^[0-9a-f]+ <.*>:$/ {
    f = ($0 ~ /core::ecdh(_p224)?::/ || $0 ~ /p224::|primeorder::|elliptic_curve::/ || $0 ~ /core::ecdsa::p256::/) && ($0 !~ /scrub_dead_stack/)
    n += m; m = 0
    if (f) { n += 8; nsym++ }
    next }
  !f { next }
  /^[ \t]+[0-9a-f]+:[ \t]+push / { n += 8 }'"$frame_awk"'
  END { print n+m, nsym+0 }' "$ALL")
ecdh_bound="${ecdh_out% *}"; ecdh_syms="${ecdh_out#* }"
if [ "$ecdh_syms" -lt 30 ]; then
  echo "FAIL: ECDH 프레임 합 계산 대상 심볼 ${ecdh_syms} 개 — 매처가 동작하지 않는다"; fail=1
elif [ "$scrub_bytes" -lt "$ecdh_bound" ]; then
  echo "FAIL: scrub_dead_stack ${scrub_bytes} byte < ECDH 경로 프레임 합 상한 ${ecdh_bound} byte"
  echo "      — p256/mod.rs 의 SCRUB_WORDS 를 늘려라."
  fail=1
else
  echo "[OK] 소거 길이 ${scrub_bytes} byte ≥ ECDH 경로 프레임 합 상한 ${ecdh_bound} byte (${ecdh_syms} 심볼)"
fi

# (10) AES SW 폴백 블록 경로 (2026-12 6차) — AES 명령이 없는 CPU 에서만 쓰인다.
#     S-box 는 표가 아니라 불 회로(`sub_bytes8_ct` / `inv_sub_bytes8_ct`, 8 바이트 병렬),
#     선형층은 고정 시프트·마스크. 구조: 구동 함수(`encrypt_impl`/`decrypt_impl`)는 포인터와
#     라운드 카운터만 다루고, 상태 연산은 전부 인라인 금지 말단 함수 안에서 한다.
#       (10a) 말단 함수: 조건 분기 0, call 0. S-box 말단은 rip 상대 접근 0, 스택 접근은
#             black_box 포인터 슬롯(`lea` 로 주소를 잡는 슬롯)과 진입 직후 저장하는 인자
#             포인터(%rdi) 슬롯뿐. 선형 말단은 스택 접근 0, 재배치는 상수 풀(.LCPI)뿐.
#       (10b) 구동 함수: 조건 분기 ≤ 1 (라운드 루프), 재배치 대상은 말단 함수와 memset 뿐,
#             상태를 직접 계산하는 논리·시프트 명령 0 개 (있으면 상태가 callee-saved
#             레지스터에 실려 말단 함수의 push 로 소거되지 않는 스택에 남을 수 있다 —
#             복호 마지막 라운드에서 실제로 그랬다), 반환 전 상태·작업 버퍼 42 워드 소거.
#       (10c) rlib 안에서 S-box / 역 S-box 바이트열로 시작하는 .rodata 섹션을 `core::aes::`
#             함수가 재배치로 참조하지 않는다. 그런 섹션이 하나도 없으면 그것으로 통과다.
#             양성 대조는 AES 자신의 공개 상수 RCON 이다: 같은 섹션 찾기·재배치 매처로
#             "RCON 으로 시작하는 섹션" 과 "그것을 참조하는 core::aes 함수" 를 찾아야 한다.
#             (2026-12 7차 전에는 같은 표를 쓰던 ARIA 가 양성 대조였다. ARIA 가 표를 버려
#             rlib 에서 S-box 표가 사라졌고, SEED 도 표를 버릴 수 있어 다른 암호에 기대지 않는다.)
#     검사하지 않는 것: 레지스터 잔류값, 다른 섹션 중간에 묻힌 표, x86_64 외 아키텍처.
#     가드 회귀 시험 (버릴 사본에서 수동 실행 — 각각 반드시 exit 1):
#       (2026-12 6차에 여섯 가지 모두 확인, 변이 없는 사본은 exit 0)
#       sub_bytes8_ct 본문을 SBOX 표 조회로 / sub_bytes8_ct 를 `#[inline(always)]` 로 /
#       dec_last_linear 를 `#[inline(always)]` 로 / 회로 매크로의 black_box 3 개 삭제 /
#       encrypt_impl 의 작업 버퍼를 `Zeroizing` 없이 / xtime_w 를 256 바이트 표 조회로.
#       (10c) 의 양성 대조를 RCON 으로 바꾼 뒤 (2026-12 7차): `INV_SBOX` 를 non-test 로 만들고
#       compute_dec_keys 에 `dec[0][0] = INV_SBOX[..]` 를 넣으면 → exit 1 ("AES 함수가 S-box 표를 참조").
SBOX_LEAF_AWK='
  /^[ \t]+[0-9a-f]+:[ \t]/ {
    ins = $0; sub(/^[ \t]+[0-9a-f]+:[ \t]+/, "", ins); sub(/[ \t]+$/, "", ins)
    if (ins ~ /^push /) next
    first++
    if (ins !~ /\(%rsp\)/) next
    off = ins; sub(/\(%rsp\).*/, "", off); sub(/.*[ ,]/, "", off); off = "s" off
    if (first == 1 && ins ~ /^mov +%rdi,-?(0x[0-9a-f]+)?\(%rsp\)$/) { arg = off; next }
    if (ins ~ /^lea +-?(0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/) { bb[off] = 1; next }
    if (ins ~ /^mov +%r[a-z0-9]+,-?(0x[0-9a-f]+)?\(%rsp\)$/) { st[off] = 1; next }
    if (ins ~ /^mov +-?(0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/) { ld[off] = 1; next }
    bad++
  }
  END {
    for (o in st) if (!(o in bb)) bad++
    for (o in ld) if (!(o in bb) && o != arg) bad++
    nbb = 0; for (o in bb) nbb++
    print bad + 0, nbb }'
check_sbox_leaf() { # $1 = 함수 이름
  check_sym "aes::${1}" "aes::${1}${SFX}" 0
  local B; B="$(rel_body "aes::${1}${SFX}")"
  [ -n "$B" ] || return   # 심볼 부재는 check_sym 이 이미 FAIL 처리
  local n_tab out n_bad n_bb
  n_tab=$(printf '%s\n' "$B" | grep -cE '\(%rip\)|[[:space:]]call |R_X86_64_' || true)
  out=$(printf '%s\n' "$B" | awk "$SBOX_LEAF_AWK"); n_bad="${out% *}"; n_bb="${out#* }"
  if [ "$n_tab" -ne 0 ]; then
    echo "FAIL: aes::${1} 에 rip 상대 접근/call/재배치 ${n_tab} 개 — 표 조회로 되돌아갔는지 확인"; fail=1
  elif [ "$n_bb" -lt 1 ]; then
    echo "FAIL: aes::${1} 에서 black_box 포인터 슬롯을 찾지 못함 — 스택 검사 매처가 동작하지 않는다"; fail=1
  elif [ "$n_bad" -ne 0 ]; then
    echo "FAIL: aes::${1} 에 허용되지 않은 스택 접근 ${n_bad} 개 — 상태 의존 중간값이 소거되지 않는 스택에 남는다"; fail=1
  else
    echo "[OK] aes::${1} 표 조회 0 개, 스택 spill 0 개"
  fi
}
check_sbox_leaf sub_bytes8_ct
check_sbox_leaf inv_sub_bytes8_ct
check_linear_leaf() { # $1 = 함수 이름
  check_sym "aes::${1}" "aes::${1}${SFX}" 0
  local B; B="$(rel_body "aes::${1}${SFX}")"
  [ -n "$B" ] || return
  local n_bad
  n_bad=$(printf '%s\n' "$B" | grep -E '\(%rsp\)|[[:space:]]call |R_X86_64_' | grep -cvE 'R_X86_64_PC32[[:space:]]+\.LCPI' || true)
  if [ "$n_bad" -ne 0 ]; then
    echo "FAIL: aes::${1} 에 스택 접근/call/상수 풀 밖 재배치 ${n_bad} 개"; fail=1
  else
    echo "[OK] aes::${1} 스택 접근 0 개, 표 참조 0 개"
  fi
}
for f in whiten enc_linear enc_last_linear dec_linear dec_last_linear; do check_linear_leaf "$f"; done
check_aes_driver() { # $1 = 함수 이름, $2 = S-box 말단, $3 = 허용 재배치 대상 (말단 함수 이름 정규식)
  check_sym "aes::${1}" "aes::${1}${SFX}" 1
  local B; B="$(rel_body "aes::${1}${SFX}")"
  [ -n "$B" ] || return
  local n_rel n_sbox n_op n_wipe
  # 지역 심볼의 재배치는 demangle 되지 않은 섹션 이름(`.text._RNv…<len><이름>`)으로 찍힌다.
  n_rel=$(printf '%s\n' "$B" | grep -E 'R_X86_64_' \
          | grep -cvE "R_X86_64_[A-Z0-9]+[[:space:]]+(memset|\.text\.[A-Za-z0-9_]*[0-9](${3})(\.llvm\.[0-9]+)?)-0x4\$" || true)
  n_sbox=$(printf '%s\n' "$B" | grep -cE "R_X86_64_[A-Z0-9]+[[:space:]]+\.text\.[A-Za-z0-9_]*[0-9]${2}(\.llvm\.[0-9]+)?-0x4\$" || true)
  # 논리·시프트 명령 (같은 레지스터끼리의 `xor %eax,%eax` 0 만들기는 제외; 색인용 `shl` 은 세지 않는다).
  n_op=$(printf '%s\n' "$B" | grep -E '^[[:space:]]+[0-9a-f]+:[[:space:]]+(v?p?(and|or|xor)[a-z]*|shld|shrd|shr|sar|rol|ror|not|neg|i?mul)[a-z]* ' \
         | grep -cvE 'xor +%e([a-z0-9]+),%e\1$' || true)
  n_wipe=$(printf '%s\n' "$B" | grep -cE 'movq +\$0x0,(0x[0-9a-f]+)?\(%rsp\)' || true)
  if [ "$n_rel" -ne 0 ]; then
    echo "FAIL: aes::${1} 에 말단 함수·memset 외의 재배치 ${n_rel} 개 — 표/다른 호출이 생겼는지 확인"; fail=1
  elif [ "$n_sbox" -lt 4 ]; then
    echo "FAIL: aes::${1} 의 ${2} 호출 ${n_sbox} 개 (최소 4) — 회로가 인라인되었거나 쓰이지 않는다"; fail=1
  elif [ "$n_op" -ne 0 ]; then
    echo "FAIL: aes::${1} 가 상태를 직접 계산한다 (논리·시프트 명령 ${n_op} 개) — 말단 함수가 인라인되었는지 확인"; fail=1
  elif [ "$n_wipe" -lt 42 ]; then
    echo "FAIL: aes::${1} 의 스택 0 저장 ${n_wipe} 개 (최소 42 = 상태 2 + 작업 버퍼 40)"; fail=1
  else
    echo "[OK] aes::${1}: ${2} 호출 ${n_sbox} 개, 상태 직접 연산 0 개, 소거 ${n_wipe} 워드"
  fi
}
check_aes_driver encrypt_impl sub_bytes8_ct     'whiten|sub_bytes8_ct|enc_linear|enc_last_linear'
check_aes_driver decrypt_impl inv_sub_bytes8_ct 'whiten|inv_sub_bytes8_ct|dec_linear|dec_last_linear'
# (10c)
sec_starting_with() { # $@ = 섹션 첫 16 바이트(`objdump -s` 첫 줄의 hex 열)의 접두 — 하나라도 맞으면 섹션 이름을 낸다
  objdump -s "$LIB" 2>/dev/null | awk -v pats="$*" '
    BEGIN { np = split(pats, P, " ") }
    /^Contents of section /{ sec = $4; sub(/:$/, "", sec); n = 0; next }
    { n++ }
    n == 1 { h = $2 $3 $4 $5; for (k = 1; k <= np; k++) if (index(h, P[k]) == 1) { print sec; break } }' | sort -u
}
sec_users() { # stdin = 섹션 이름 목록 → 그 섹션을 참조하는 core::aes 함수 머리줄 + "HITS <재배치 수>"
  awk '
    NR == FNR { secs[$0] = 1; next }
    /^[0-9a-f]+ <.*>:$/ { fn = $0; next }
    /R_X86_64_/ { for (s in secs) if (index($0, s "-") > 0 || index($0, s "+") > 0) { hit++; if (fn ~ /core::aes::/) print fn } }
    END { print "HITS " hit + 0 }' - "$REL"
}
# 양성 대조: RCON = 01 02 04 08 10 20 40 80 1b 36 (키 스케줄이 공개 색인 i/Nk 로 읽는 AES 자신의 상수).
CTLSEC="$(sec_starting_with 01020408102040801b36)"
ctl_aes=""
[ -z "$CTLSEC" ] || ctl_aes="$(printf '%s\n' "$CTLSEC" | sec_users | grep -v '^HITS ' | sort -u)"
TABSEC="$(sec_starting_with 637c777bf26b6fc53001672bfed7ab76 52096ad53036a538bf40a39e81f3d7fb)"
if [ -z "$CTLSEC" ]; then
  echo "FAIL: 양성 대조 — RCON 바이트열로 시작하는 섹션을 찾지 못함 (섹션 매처가 동작하지 않는다)"; fail=1
elif [ -z "$ctl_aes" ]; then
  echo "FAIL: 양성 대조 — RCON 섹션을 참조하는 core::aes 함수를 찾지 못함 (재배치 매처가 동작하지 않는다)"; fail=1
elif [ -z "$TABSEC" ]; then
  echo "[OK] S-box 표 섹션 0 개 — rlib 에 S-box / 역 S-box 표가 없다 (양성 대조: RCON 섹션을 참조하는 core::aes 함수 $(printf '%s\n' "$ctl_aes" | wc -l | tr -d ' ') 개 발견)"
else
  n_tabsec=$(printf '%s\n' "$TABSEC" | wc -l)
  tab_users=$(printf '%s\n' "$TABSEC" | sec_users)
  n_hits=$(printf '%s\n' "$tab_users" | sed -n 's/^HITS //p')
  aes_users=$(printf '%s\n' "$tab_users" | grep -v '^HITS ' | sort -u)
  if [ -n "$aes_users" ]; then
    echo "FAIL: AES 함수가 S-box 표를 참조한다:"; printf '%s\n' "$aes_users" | sed 's/^/      /'; fail=1
  else
    echo "[OK] S-box 표 섹션 ${n_tabsec} 개 (재배치 ${n_hits:-0} 개) — core::aes 의 참조 0 개"
  fi
fi

# (11) FFDH 래퍼의 죽은 스택 소거 + 하이브리드 Engine 진입점의 통과 모양 (2026-12 6차).
#     FFDH 의 큰 수는 전부 힙에 있지만 지수 limb·4-bit 창 값·반입 바이트의 spill 은 스택에
#     남는다 (프로브 실측: x 의 limb 1 개). ECDH 와 같은 모양으로 가둔다.
#       (11a) `DhParams::{sample_private_key_with_drbg, derive_public, derive_shared,
#             import_private_key}` 와 Engine `dh_keygen` — inner → scrub → ret, 래퍼 프레임 없음.
#       (11b) 래퍼를 그대로 부르기만 하는 Engine 진입점 — `dh_agree`, `dh_import_private_key`,
#             하이브리드 3 종 — 의 모양 고정: 코어 함수를 **직접** 부르고 (인라인되면 그 본문
#             프레임이 소거가 닿지 않는 Engine 프레임이 된다), 프레임이 작고, memcpy /
#             `rep movs` / 스택을 거치는 xmm 이동이 없다 (반환값은 sret 포인터로 바로 쓰인다).
#             오늘 프레임: 하이브리드 keygen 0x38, encapsulate 0x48, 나머지 0 — 포인터·락
#             guard·오류 문자열만 담긴다 (프로브로 확인).
#       (11c) `pow_secret_exponent` 가 독립 심볼이고, 창 선택이 마스크 대입
#             (`ct_assign_slice`) 이며 jump table 이 없고 분기 수가 오늘 수준이다.
#       (11d) 소거 길이 ≥ 다섯 `*_inner` 에서 재배치로 도달 가능한 모든 심볼의 프레임 합
#             (이 rlib + crypto-bigint/ctutils/cmov/zeroize rlib; 재귀 없음 → 어떤 호출
#             사슬도 이 합을 넘지 못한다). 운영 DRBG (AES-256) 의 generate/reseed 포함.
#     검사하지 않는 것: 레지스터 잔류값, (11b) 프레임의 GPR spill 내용, std/libc (할당자,
#     memcpy) 프레임, 재배치가 없는 간접 호출 (vtable) 의 대상, 해제된 힙 블록의 내용
#     (힙은 src/core/dh.rs 의 소스 스캔 시험과 스크래치 할당자 프로브로 확인).
#     회귀 시험 (수동): dh.rs `derive_shared` 의 `scrub_dead_stack()` 호출을 지우거나
#     `derive_shared_inner` 의 `#[inline(never)]` 를 지우면 → 반드시 exit 1.
DHP='crypto_module::core::dh::DhParams'
check_scrub_wrapper "dh sample_private_key_with_drbg" "dh::DhParams>?::sample_private_key_with_drbg${SFX}" "<${DHP}>::sample_private_key_inner" noframe
check_scrub_wrapper "dh derive_public"                "dh::DhParams>?::derive_public${SFX}"                "<${DHP}>::derive_public_inner"      noframe
check_scrub_wrapper "dh derive_shared"                "dh::DhParams>?::derive_shared${SFX}"                "<${DHP}>::derive_shared_inner"      noframe
check_scrub_wrapper "dh import_private_key"           "dh::DhParams>?::import_private_key${SFX}"           "<${DHP}>::import_private_key_inner" noframe
check_scrub_wrapper "Engine dh_keygen" "<${ENG}>::dh_keygen${SFX}" "<${ENG}>::dh_keygen::keygen_inner" noframe

check_passthrough() { # $1 = 표시명, $2 = 심볼 정규식, $3 = 직접 불러야 하는 함수 이름 (재배치 줄의 `이름-0x4`), $4 = 프레임 상한 (byte)
  local B fr; B="$(rel_body "$2")"
  if [ -z "$B" ]; then
    echo "FAIL: ${1} 심볼을 찾지 못함 — 통과 모양 검사 불가"; fail=1; return
  fi
  if ! printf '%s\n' "$B" | awk -v c="${3}-0x" '/R_X86_64_[A-Z0-9_]+[ \t]/ && index($0, c) > 0 { ok = 1 } END { exit ok ? 0 : 1 }'; then
    echo "FAIL: ${1} 가 ${3} 를 직접 부르지 않는다 (인라인됨?) — 본문 프레임이 소거 밖에 놓인다"; fail=1; return
  fi
  fr=$(printf '%s\n' "$B" | awk "$frame_awk"' END { print m+0 }')
  if [ "$fr" -gt "$4" ]; then
    echo "FAIL: ${1} 프레임 ${fr} byte > 상한 ${4} byte — 무엇이 담기는지 disassembly 로 확인"; fail=1; return
  fi
  if printf '%s\n' "$B" | grep -Eq 'memcpy|memmove|rep movs|%[xy]mm[0-9]+,.*\(%rsp\)|\(%rsp\),%[xy]mm[0-9]+'; then
    echo "FAIL: ${1} 가 memcpy / rep movs / 스택 경유 xmm 이동을 쓴다 — 반환값 사본 의심"; fail=1; return
  fi
  echo "[OK] ${1}: ${3} 직접 호출, 프레임 ${fr} byte ≤ ${4}, 값 복사 없음"
}
check_passthrough "Engine dh_agree"              "<${ENG}>::dh_agree${SFX}"              "derive_shared"      64
check_passthrough "Engine dh_import_private_key" "<${ENG}>::dh_import_private_key${SFX}" "import_private_key" 64
check_passthrough "Engine hybrid_kex_responder_keygen"      "<${ENG}>::hybrid_kex_responder_keygen${SFX}"      "responder_keygen_with_drbg" 128
check_passthrough "Engine hybrid_kex_initiator_encapsulate" "<${ENG}>::hybrid_kex_initiator_encapsulate${SFX}" "initiator_encapsulate"      128
check_passthrough "Engine hybrid_kex_responder_decapsulate" "<${ENG}>::hybrid_kex_responder_decapsulate${SFX}" "responder_decapsulate"      128

POWB="$(rel_body "dh::DhParams>?::pow_secret_exponent${SFX}")"
if [ -z "$POWB" ]; then
  echo "FAIL: dh pow_secret_exponent 심볼을 찾지 못함 — 창 선택 검사 불가"; fail=1
else
  n_sel=$(printf '%s\n' "$POWB" | grep -cE 'R_X86_64_[A-Z0-9_]+[[:space:]].*ct_assign_slice' || true)
  n_jt=$(printf '%s\n' "$POWB" | grep -cE '^[[:space:]]+[0-9a-f]+:[[:space:]]+jmp +\*' || true)
  n_pj=$(printf '%s\n' "$POWB" | grep -E '^[[:space:]]+[0-9a-f]+:[[:space:]]+j[a-z]+ ' | grep -cvE '[[:space:]]jmp ' || true)
  if [ "$n_sel" -lt 1 ]; then
    echo "FAIL: dh pow_secret_exponent 에 ct_assign_slice 호출이 없다 — 창 선택이 마스크 대입이 아닐 수 있다"; fail=1
  elif [ "$n_jt" -ne 0 ]; then
    echo "FAIL: dh pow_secret_exponent 에 간접 jmp ${n_jt} 개 — 창 값에 의한 dispatch 인지 확인"; fail=1
  elif [ "$n_pj" -gt 70 ]; then
    echo "FAIL: dh pow_secret_exponent 조건 분기 ${n_pj} 개 (허용 70) — 창 값 의존 분기가 생겼는지 확인"; fail=1
  else
    echo "[OK] dh pow_secret_exponent: ct_assign_slice 선택, 간접 jmp 0 개, 조건 분기 ${n_pj} 개"
  fi
fi

DEPS="$(mktemp)"
trap 'rm -f "$ASM" "$ALL" "$REL" "$DEPS"' EXIT
n_dep=0
for dep in "$TD"/release/deps/libcrypto_bigint-*.rlib "$TD"/release/deps/libctutils-*.rlib \
           "$TD"/release/deps/libcmov-*.rlib "$TD"/release/deps/libzeroize-*.rlib; do
  [ -f "$dep" ] || continue
  objdump -dr -C --no-show-raw-insn "$dep" 2>/dev/null >> "$DEPS"
  case "$dep" in */libcrypto_bigint-*) n_dep=$((n_dep + 1)) ;; esac
done
ffdh_out=$(awk -v roots="DhParams>::sample_private_key_inner|DhParams>::derive_public_inner|DhParams>::derive_shared_inner|DhParams>::import_private_key_inner|CryptoEngine>::dh_keygen::keygen_inner" '
  function hex(s,   i, c, v) { v = 0; s = tolower(s)
    for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); if (c == 0) break; v = v * 16 + c - 1 }
    return v }
  # 함수마다 섹션이 따로 있다 — 지역 심볼의 재배치는 섹션 이름으로 찍히므로 섹션 → 심볼 표를 만든다.
  /^Disassembly of section / { sec = $4; sub(/:$/, "", sec); next }
  /^[0-9a-f]+ <.*>:$/ {
    cur = $0; sub(/^[0-9a-f]+ </, "", cur); sub(/>:$/, "", cur)
    if (!(cur in fr)) fr[cur] = 8
    if (sec != "") secsym[sec] = cur
    next }
  cur == "" { next }
  /^[ \t]+[0-9a-f]+:[ \t]+push / { fr[cur] += 8 }
  /(sub|add) +\$0x[0-9a-f]+,%rsp/ { s = $0; sub(/.*\$0x/, "", s); v = hex(s); if (v > mx[cur]) mx[cur] = v }
  /lea +-0x[0-9a-f]+\(%rsp\),%r11/ { s = $0; sub(/.*lea +-0x/, "", s); v = hex(s); if (v > mx[cur]) mx[cur] = v }
  /R_X86_64_(PLT32|GOTPCREL|GOTPCRELX|REX_GOTPCRELX|PC32)[ \t]/ {
    t = $0; sub(/.*R_X86_64_[A-Z0-9_]+[ \t]+/, "", t); sub(/[-+]0x[0-9a-f]+$/, "", t)
    edges[cur] = edges[cur] "\n" t }
  END {
    nr = split(roots, R, "|")
    for (s in fr) for (i = 1; i <= nr; i++) if (index(s, R[i]) > 0) { if (!(s in seen)) { q[++qn] = s; seen[s] = 1 }; found[i] = 1 }
    for (i = 1; i <= nr; i++) if (!found[i]) missing++
    for (h = 1; h <= qn; h++) {
      s = q[h]; total += fr[s] + mx[s]
      n = split(edges[s], E, "\n")
      for (j = 1; j <= n; j++) {
        t = E[j]; if (t == "") continue
        if (t in secsym) t = secsym[t]
        if ((t in fr) && !(t in seen) && index(t, "scrub_dead_stack") == 0) { seen[t] = 1; q[++qn] = t }
        if (index(t, "crypto_bigint") > 0 && (t in fr)) nbig++
      }
    }
    print total + 0, qn + 0, missing + 0, nbig + 0 }' "$REL" "$DEPS")
set -- $ffdh_out
ffdh_bound="$1"; ffdh_syms="$2"; ffdh_missing="$3"; ffdh_big="$4"
if [ "$n_dep" -lt 1 ]; then
  echo "FAIL: ${TD}/release/deps 에서 crypto-bigint rlib 을 찾지 못함 — FFDH 프레임 합 계산 불가"; fail=1
elif [ "$ffdh_missing" -ne 0 ] || [ "$ffdh_syms" -lt 40 ] || [ "$ffdh_big" -lt 10 ]; then
  echo "FAIL: FFDH 도달 가능 심볼 ${ffdh_syms} 개 (루트 누락 ${ffdh_missing}, crypto-bigint 호출 ${ffdh_big}) — 매처가 동작하지 않는다"; fail=1
elif [ "$scrub_bytes" -lt "$ffdh_bound" ]; then
  echo "FAIL: scrub_dead_stack ${scrub_bytes} byte < FFDH 경로 프레임 합 상한 ${ffdh_bound} byte"
  echo "      — p256/mod.rs 의 SCRUB_WORDS 를 늘려라."
  fail=1
else
  echo "[OK] 소거 길이 ${scrub_bytes} byte ≥ FFDH 경로 프레임 합 상한 ${ffdh_bound} byte (도달 가능 ${ffdh_syms} 심볼)"
fi

if [ "$fail" -eq 0 ]; then
  echo "[OK] scalar_mul 상수시간 유지 — 비밀 색인 주소 없음, 분기 ${n_br} 개(루프 제어)."
  exit 0
fi

echo
echo "조치:"
echo " - '조건 분기 N 개 (허용 M)' / 색인·dispatch 패턴: scalar_mul.rs::ct_table_select,"
echo "   field.rs(fe_sub/sub_p_if_ge — fe_mul 의 Solinas 감산 포함), point.rs(ct_select_fe),"
echo "   scalar.rs(sub_n_if_ge) 의 core::hint::black_box 배리어가 제거되었는지 확인하라."
echo " - '심볼을 찾지 못함' / '스캔 루프를 찾지 못함' / '양성 대조': 코드 결함이 아니라 가드가"
echo "   검사 대상을 잃은 것이다 — 인라인 경계나 objdump 출력 형식이 바뀌었는지 disassembly 로"
echo "   확인하고 본 스크립트를 갱신하라 (검사 없이 통과시키지 말 것)."
exit 1
