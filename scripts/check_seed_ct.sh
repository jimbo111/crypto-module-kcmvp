#!/usr/bin/env bash
# SEED 상수시간 회귀 검사 (2026-12 7차) — **컴파일된 기계어** 수준.
#
# 배경: SEED 의 G 함수는 S-box 두 개(S0, S1)를 상태⊕라운드키 바이트(블록 경로, 라운드당 3 회)와
# 키 워드(키 스케줄)로 색인하는 256-byte 표 조회였다 — 평문·키에 대한 캐시 타이밍 채널.
# SEED 는 HW 가속이 없어 모든 SEED 사용자와 SEED 기반 CTR_DRBG 가 이 경로를 탄다.
# 지금은 표 대신 불 회로(`seed_sbox_lanes!`: 체 동형 + Boyar–Peralta 역원)를 계산한다.
#
# 구조 (src/core/seed.rs):
#   - 말단 `round_ct` (Feistel 한 라운드, G 3 회) / `ks_pair_ct` (키 스케줄 두 라운드, G 4 개):
#     인라인 금지, 인자는 작업 버퍼 포인터 하나. 상태·라운드키·중간값·회로의 선이 전부 그 버퍼에 있다.
#   - 구동 `encrypt_rounds` / `decrypt_rounds` / `SeedKey128::new`: 버퍼에 싣고, 말단을 부르고,
#     결과를 꺼내고, 버퍼를 소거할 뿐 — 상태를 계산하지 않는다.
#
# 검사:
#   (0) 양성 대조: 분기 매처가 실제로 조건 분기를 찾는다 (SEED CTR 모드 본문).
#   (1) 말단 2 개: 조건 분기 0, call 0, rip 상대 접근 0, 재배치 0, 색인 주소(`(base,index)`)로
#       메모리를 읽거나 쓰는 명령 0 (`lea` 산술 제외), 스택 접근은 `black_box` 포인터 슬롯
#       (64-bit 저장 → `lea` → 64-bit 적재 세 명령 묶음)뿐. 그 밖의 스택 접근 = 선·상태 값의 spill.
#       AND 명령 수가 회로 크기(말단당 G 3 회 / 2 회 × AND 32)에 못 미치면 회로가 사라진 것.
#   (2) 블록 구동 2 개: 조건 분기 ≤ 1 (소거 루프), 재배치 대상은 `round_ct` 와 memset 뿐,
#       `round_ct` 호출 16 회, 상태를 직접 계산하는 논리·시프트 명령 0, 마지막 호출 뒤
#       스택 0 저장 ≥ 336 byte (작업 버퍼 u32 × 84).
#   (3) `SeedKey128::new`: 재배치 대상은 `ks_pair_ct` 와 memset 뿐, 호출 8 회, 논리·시프트 0,
#       마지막 호출 뒤 스택 0 저장 ≥ 768 byte (작업 버퍼 u64 × 80 + staged u32 × 32).
#       (반환 슬롯 복사·호출부 재복사는 check_key_schedule_residue.sh 가 본다.)
#   (4) rlib 어디에도 S0 / S1 표의 첫 16 바이트가 없다 (표는 `#[cfg(test)]` 전용).
#       양성 대조: 같은 방법으로 문자열 "SEED-128" 은 찾는다.
#
# 검사하지 **않는** 것 (한계): 레지스터 잔류값 (블록 적재·저장에 쓰는 xmm 포함), 소거 루프의
# 반복 횟수는 `add`/`cmp` 즉치값에서 추정, debug 빌드, x86_64 외 아키텍처 (aarch64 는 2026-12
# 에 수동으로 확인: 말단의 스택 접근은 포인터 슬롯 하나, 조건 분기·adrp 0).
#
# 가드 회귀 시험 (버릴 사본에서 수동 실행 — 각각 반드시 exit 1, 변이 없는 사본은 exit 0;
# 2026-12 7차에 여섯 가지 모두 확인):
#   `round_ct` 의 첫 G 를 S0/S1 표 조회로 / `round_ct` 를 `#[inline(always)]` 로 /
#   `ks_pair_ct` 를 `#[inline(always)]` 로 / 회로 매크로의 `black_box` 전부 삭제 /
#   `crypt_rounds` 의 작업 버퍼를 `Zeroizing` 없이 / `expand` 의 작업 버퍼를 `Zeroizing` 없이.
#
# 심볼을 못 찾으면 FAIL (검사 없이 OK 를 내지 않는다). 툴체인(`rustc --version`)이나 최적화
# 옵션이 바뀌면 반드시 재실행. FAIL 이면 disassembly 부터 볼 것.
#
# 사용: ./scripts/check_seed_ct.sh
# 종료코드 0 = 클린, 1 = 회귀 감지 **또는 검사 불가** (fail-closed).

set -uo pipefail
cd "$(dirname "$0")/.."

if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  echo "FAIL: CARGO_BUILD_TARGET=${CARGO_BUILD_TARGET} 설정됨 — 본 가드는 호스트 빌드만 검사한다."
  exit 1
fi

# 아래 매처는 전부 x86-64 AT&T 문법이다. 다른 아키텍처에서는 심볼은 찾아도 패턴이 하나도 맞지
# 않아 검사가 공허하게 통과한다 — 검증할 수 없는 호스트에서는 거부한다.
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
case "$HOST" in
  x86_64-*) ;;
  *) echo "FAIL: 호스트 '${HOST}' 는 본 가드가 검증할 수 없는 아키텍처 (x86_64 전용 매처)."
     exit 1 ;;
esac

echo "[*] release 빌드 (opt-level=3) ..."
cargo build --release --lib --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }

TD="$(cargo metadata --format-version 1 --no-deps 2>/dev/null \
      | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
[ -n "$TD" ] || { echo "FAIL: cargo metadata 에서 target_directory 를 얻지 못함"; exit 1; }
LIB="$TD/release/libcrypto_module.rlib"
[ -f "$LIB" ] || { echo "FAIL: 산출물 없음: $LIB"; exit 1; }
STALE="$(find src build.rs Cargo.toml -newer "$LIB" \( -name '*.rs' -o -name Cargo.toml \) | head -1)"
[ -z "$STALE" ] || { echo "FAIL: 오래된 rlib — ${STALE} 가 ${LIB} 보다 새롭다"; exit 1; }
echo "[*] 검사 대상: $LIB"

REL="$(mktemp)"
trap 'rm -f "$REL"' EXIT
# demangle(-C) + 재배치(-r): rlib 는 링크 전이라 call 대상이 재배치 줄에만 나온다.
objdump -dr -C --no-show-raw-insn "$LIB" 2>/dev/null > "$REL"
[ -s "$REL" ] || { echo "FAIL: objdump 출력 없음 (objdump 부재?)"; exit 1; }

# 심볼 본문: $1 = 헤더 줄에 대한 awk 정규식. 여러 심볼이 맞으면 모두 이어 붙는다.
body() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/{f=($0 ~ pat)} f{print}' "$REL"; }
n_headers() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/ && $0 ~ pat {n++} END{print n+0}' "$REL"; }
jcc() { grep -E '^\s+[0-9a-f]+:\s+j[a-z]+ ' | grep -cvE '\sjmp ' || true; }
SFX='(::h[0-9a-f]+)?(\\.llvm\\.[0-9]+)?>:$'
# 지역 심볼의 재배치는 demangle 되지 않은 섹션 이름(`.text._RNv…<len><이름>`)으로 찍힌다.
callee_re() { printf 'R_X86_64_[A-Z0-9]+[[:space:]]+\\.text\\.[A-Za-z0-9_]*[0-9]%s(\\.llvm\\.[0-9]+)?-0x4$' "$1"; }
# 상태를 직접 계산하는 논리·시프트 명령 (같은 레지스터끼리의 0 만들기는 제외).
OPS_RE='^[[:space:]]+[0-9a-f]+:[[:space:]]+(v?p?(and|or|xor)[a-z]*|shld|shrd|shl|shr|sar|rol|ror|not|neg|i?mul)[a-z]* '
ZERO_IDIOM_RE='(xor|pxor|xorps|vpxor|vxorps) +(%[a-z0-9]+),\2(,\2)?$'

fail=0

# 마지막 `call` 뒤의 스택 0 저장 바이트 수. 뒤로 가는 조건 분기(루프) 안의 저장은
# 바로 앞 `add $STEP` / `cmp $END` 에서 추정한 반복 횟수를 곱한다.
ZERO_AWK='
  function hexval(s,    i, c, v) { v = 0; s = tolower(s); sub(/^0x/, "", s)
    for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); if (c == 0) return -1; v = v * 16 + c - 1 }
    return v }
  /^[ \t]+[0-9a-f]+:[ \t]/ {
    a = $1; sub(/:$/, "", a); n++; addr[n] = hexval(a)
    t = $0; sub(/^[ \t]+[0-9a-f]+:[ \t]+/, "", t); sub(/[ \t]+$/, "", t); ins[n] = t
    if (t ~ /^call /) last = n }
  END {
    for (i = last + 1; i <= n; i++) {
      mult[i] = (mult[i] == "" ? 1 : mult[i])
      if (ins[i] ~ /^j[a-z]+ +[0-9a-f]+ / && ins[i] !~ /^jmp /) {
        tgt = ins[i]; sub(/^j[a-z]+ +/, "", tgt); sub(/ .*/, "", tgt); tv = hexval(tgt)
        if (tv >= 0 && tv < addr[i]) {
          step = 0; end = 0
          for (j = i - 1; j > last && j >= i - 3; j--) {
            if (ins[j] ~ /^add +\$0x[0-9a-f]+,%r/) { s = ins[j]; sub(/^add +\$/, "", s); sub(/,.*/, "", s); step = hexval(s) }
            if (ins[j] ~ /^cmp +\$0x[0-9a-f]+,%r/) { s = ins[j]; sub(/^cmp +\$/, "", s); sub(/,.*/, "", s); end = hexval(s) }
          }
          it = (step > 0 && end > 0) ? int(end / step) : 1
          for (j = last + 1; j < i; j++) if (addr[j] >= tv) mult[j] = it
        }
      }
    }
    for (i = last + 1; i <= n; i++) {
      if (ins[i] !~ /^mov[bwlq] +\$0x0,-?(0x[0-9a-f]+)?\(%rsp[,)]/) continue
      w = substr(ins[i], 4, 1); bytes += (w == "q" ? 8 : w == "l" ? 4 : w == "w" ? 2 : 1) * (mult[i] == "" ? 1 : mult[i])
    }
    print bytes + 0 }'

# ---- (0) 양성 대조
B="$(body 'aes::aes_ctr_crypt::<<crypto_module::core::seed::SeedKey128>::ctr_crypt::\{closure#0\}>>:$')"
if [ -z "$B" ]; then
  echo "FAIL: 양성 대조 심볼(SEED CTR 모드 본문)을 찾지 못함 — 심볼명 변경/인라인?"; fail=1
else
  nb=$(printf '%s\n' "$B" | jcc)
  if [ "$nb" -lt 1 ]; then
    echo "FAIL: SEED CTR 모드 본문에서 조건 분기 ${nb} 개 — 분기 매처가 동작하지 않는다"; fail=1
  else
    echo "[OK] 양성 대조: SEED CTR 모드 본문 조건 분기 ${nb} 개 (매처 동작)"
  fi
fi

# ---- (1) 말단 함수
# 스택 접근은 `mov %r64,S(%rsp)` → `lea S(%rsp),%r64` → `mov S(%rsp),%r64` 세 명령 묶음만 허용.
LEAF_AWK='
  /^[ \t]+[0-9a-f]+:[ \t]/ {
    t = $0; sub(/^[ \t]+[0-9a-f]+:[ \t]+/, "", t); sub(/[ \t]+$/, "", t); n++; ins[n] = t }
  END {
    R = "%r(ax|bx|cx|dx|si|di|bp|[0-9]+)"; S = "-?(0x[0-9a-f]+)?\\(%rsp\\)"
    for (i = 1; i <= n; i++) {
      t = ins[i]
      if (t ~ /^(push|pop) /) continue
      if (t ~ /^and[a-z]* /) n_and++
      # 색인 주소로 메모리에 접근 (lea 는 산술)
      if (t !~ /^lea / && t ~ /\(%[a-z0-9]+,%[a-z0-9]+(,[1248])?\)/) n_idx++
      if (t !~ /\(%rsp\)/) continue
      if (t ~ ("^mov +" R "," S "$") && ins[i + 1] ~ ("^lea +" S "," R "$") && ins[i + 2] ~ ("^mov +" S "," R "$")) {
        a = t; sub(/^mov +[^,]+,/, "", a)
        b = ins[i + 1]; sub(/^lea +/, "", b); sub(/,.*/, "", b)
        c = ins[i + 2]; sub(/^mov +/, "", c); sub(/,.*/, "", c)
        if (a == b && b == c) { n_bb++; i += 2; continue }
      }
      n_bad++
    }
    print n_bad + 0, n_bb + 0, n_idx + 0, n_and + 0 }'
check_leaf() { # $1 = 함수 이름, $2 = 최소 AND 명령 수
  local pat="core::seed::${1}${SFX}" B
  if [ "$(n_headers "$pat")" -ne 1 ]; then
    echo "FAIL: seed::${1} 심볼이 정확히 1 개가 아님 ($(n_headers "$pat") 개) — 검사 불가 (인라인/이름 변경?)"; fail=1; return
  fi
  B="$(body "$pat")"
  local nb n_tab out n_bad n_bb n_idx n_and
  nb=$(printf '%s\n' "$B" | jcc)
  n_tab=$(printf '%s\n' "$B" | grep -cE '\(%rip\)|[[:space:]]call |R_X86_64_' || true)
  out=$(printf '%s\n' "$B" | awk "$LEAF_AWK")
  read -r n_bad n_bb n_idx n_and <<< "$out"
  if [ "$nb" -ne 0 ]; then
    echo "FAIL: seed::${1} 에 조건 분기 ${nb} 개 (허용 0)"; fail=1
  elif [ "$n_tab" -ne 0 ]; then
    echo "FAIL: seed::${1} 에 rip 상대 접근/call/재배치 ${n_tab} 개 — 표 조회로 되돌아갔는지 확인"; fail=1
  elif [ "$n_idx" -ne 0 ]; then
    echo "FAIL: seed::${1} 에 색인 주소 메모리 접근 ${n_idx} 개 — 비밀로 색인하는 조회가 생겼는지 확인"; fail=1
  elif [ "$n_and" -lt "$2" ]; then
    echo "FAIL: seed::${1} 의 AND 명령 ${n_and} 개 (최소 ${2}) — S-box 회로가 이 함수 안에 없다"; fail=1
  elif [ "$n_bb" -lt 1 ]; then
    echo "FAIL: seed::${1} 에서 black_box 포인터 슬롯을 찾지 못함 — 스택 검사 매처가 동작하지 않는다"; fail=1
  elif [ "$n_bad" -ne 0 ]; then
    echo "FAIL: seed::${1} 에 허용되지 않은 스택 접근 ${n_bad} 개 — 비밀 의존 중간값이 소거되지 않는 스택에 남는다"; fail=1
  else
    echo "[OK] seed::${1} 조건 분기 0, 표 조회 0, 스택 spill 0 (배리어 ${n_bb} 개, AND ${n_and} 개)"
  fi
}
check_leaf round_ct 96      # G 3 회 × 비선형층 AND 32
check_leaf ks_pair_ct 64    # 64-bit 회로 2 회 × AND 32

# ---- (2)(3) 구동 함수
check_driver() { # $1 = 표시명, $2 = 헤더 정규식, $3 = 말단 이름, $4 = 호출 수, $5 = 최소 소거 byte
  local B
  if [ "$(n_headers "$2")" -ne 1 ]; then
    echo "FAIL: ${1} 심볼이 정확히 1 개가 아님 ($(n_headers "$2") 개) — 검사 불가 (인라인/이름 변경?)"; fail=1; return
  fi
  B="$(body "$2")"
  local nb n_rel n_call n_op n_wipe
  nb=$(printf '%s\n' "$B" | jcc)
  n_rel=$(printf '%s\n' "$B" | grep -E 'R_X86_64_' \
          | grep -vE "$(callee_re "$3")" | grep -cvE 'R_X86_64_[A-Z0-9]+[[:space:]]+memset-0x4$' || true)
  n_call=$(printf '%s\n' "$B" | grep -cE "$(callee_re "$3")" || true)
  n_op=$(printf '%s\n' "$B" | grep -E "$OPS_RE" | grep -cvE "$ZERO_IDIOM_RE" || true)
  n_wipe=$(printf '%s\n' "$B" | awk "$ZERO_AWK")
  if [ "$nb" -gt 1 ]; then
    echo "FAIL: ${1} 에 조건 분기 ${nb} 개 (허용 1 = 소거 루프)"; fail=1
  elif [ "$n_rel" -ne 0 ]; then
    echo "FAIL: ${1} 에 ${3}·memset 외의 재배치 ${n_rel} 개 — 표/다른 호출이 생겼는지 확인"; fail=1
  elif [ "$n_call" -ne "$4" ]; then
    echo "FAIL: ${1} 의 ${3} 호출 ${n_call} 개 (기대 ${4}) — 말단이 인라인되었거나 쓰이지 않는다"; fail=1
  elif [ "$n_op" -ne 0 ]; then
    echo "FAIL: ${1} 가 상태를 직접 계산한다 (논리·시프트 명령 ${n_op} 개) — 말단의 push 로 스택에 남을 수 있다"; fail=1
  elif [ "$n_wipe" -lt "$5" ]; then
    echo "FAIL: ${1} 의 마지막 호출 뒤 스택 0 저장 ${n_wipe} byte (최소 ${5}) — 작업 버퍼 소거 확인"; fail=1
  else
    echo "[OK] ${1}: ${3} 호출 ${n_call} 회, 상태 직접 연산 0, 표 참조 0, 소거 ${n_wipe} byte"
  fi
}
check_driver "seed::encrypt_rounds" "core::seed::encrypt_rounds${SFX}" round_ct 16 336
check_driver "seed::decrypt_rounds" "core::seed::decrypt_rounds${SFX}" round_ct 16 336
check_driver "SeedKey128::new" '<<crypto_module::core::seed::SeedKey128>::new>:$' ks_pair_ct 8 768

# ---- (4) 표가 산출물에 없다
# rlib (ar 묶음, 목적 파일은 압축되지 않음) 을 바이트열로 직접 찾는다 — 섹션 경계·정렬과 무관.
find_bytes() { # $1 = printf 형식 바이트열 (\\xNN…). 출력: 맞은 줄 수
  LC_ALL=C grep -c -a -F -e "$(printf "$1")" "$LIB" || true
}
n_ctl=$(find_bytes 'SEED-128')
n_s0=$(find_bytes '\xa9\x85\xd6\xd3\x54\x1d\xac\x25\x5d\x43\x18\x1e\x51\xfc\xca\x63')   # S0[0..16]
n_s1=$(find_bytes '\x38\xe8\x2d\xa6\xcf\xde\xb3\xb8\xaf\x60\x55\xc7\x44\x6f\x6b\x5b')   # S1[0..16]
if [ "$n_ctl" -lt 1 ]; then
  echo "FAIL: 양성 대조 — rlib 에서 문자열 \"SEED-128\" 을 찾지 못함 (바이트 매처가 동작하지 않는다)"; fail=1
elif [ "$n_s0" -ne 0 ] || [ "$n_s1" -ne 0 ]; then
  echo "FAIL: rlib 에 SEED S-box 표가 있다 (S0 ${n_s0} 곳, S1 ${n_s1} 곳) — 표는 #[cfg(test)] 전용이어야 한다"; fail=1
else
  echo "[OK] rlib 에 SEED S0/S1 표 없음 (양성 대조 문자열 ${n_ctl} 곳에서 발견)"
fi

if [ "$fail" -eq 0 ]; then
  echo "[OK] SEED — 블록 경로·키 스케줄에 비밀 색인 조회·비밀 의존 분기·미소거 spill 패턴 없음 (검사 범위는 머리말 참조)."
  exit 0
fi
echo
echo "조치:"
echo " - 말단의 스택 접근/AND 수/색인 접근: src/core/seed.rs 의 seed_sbox_lanes! 와 round_ct/ks_pair_ct 에서"
echo "   core::hint::black_box 배리어나 작업 버퍼 사용이 바뀌었는지 disassembly 로 확인하라."
echo " - '심볼이 정확히 1 개가 아님' / '양성 대조': 코드 결함이 아니라 가드가 검사 대상을 잃은 것이다 —"
echo "   인라인 경계나 objdump 출력 형식을 확인하고 본 스크립트를 갱신하라 (검사 없이 통과시키지 말 것)."
exit 1
