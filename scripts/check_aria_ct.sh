#!/usr/bin/env bash
# ARIA 표 없는 구현 회귀 검사 — **컴파일된 기계어** 수준 (2026-12 7차).
#
# 배경: ARIA 는 HW 가속이 없어 모든 사용자(ARIA 백엔드 CTR_DRBG 포함)가 SW 경로를 탄다.
# 예전 구현은 블록 경로와 키 스케줄에서 256 바이트 S-box 표 4 개를 상태·키 바이트로 색인했다
# (평문⊕키, 마스터 키에 대한 캐시 타이밍 채널). 지금은 S-box 가 불 회로(`sbox16`, 16 바이트
# 병렬) + 고정 아핀 변환이고, 확산층·라운드키 유도는 고정 시프트·마스크·XOR 이다.
# 이 성질은 소스가 아니라 기계어에서만 확인된다 — 컴파일러가 회로를 표로 되돌리거나,
# 상태·키 의존 중간값을 소거되지 않는 스택에 spill 할 수 있다.
#
# 구조 (src/core/aria.rs): 구동 함수는 포인터·공개 계수기만 다루고, 상태·키를 읽어 계산하는
# 일은 전부 인라인 금지 말단 함수가 한다.
#   말단 (S-box) : sbox16
#   말단 (선형)  : enter_odd enter_even link_odd_even link_even_odd leave_even
#                  exit_odd exit_even round_key_xor_rot
#   구동         : crypt_impl::<13|15|17> (블록 암·복호), round_keys_into (키 스케줄)
#
# 검사하는 것
#   (0) 양성 대조 — 매처가 실제로 무언가를 찾는지: 조건 분기(round_keys_into 의 공개 루프),
#       black_box 포인터 슬롯(sbox16), 말단 함수 재배치(구동 함수), .rodata 바이트열
#       (ARIA 키 스케줄 상수 C1). 하나라도 못 찾으면 FAIL.
#   (1) 말단 함수 9 개: 조건 분기 0, call 0, 색인 레지스터를 쓰는 메모리 접근 0.
#       sbox16 은 rip 상대 접근·재배치 0. 선형 말단은 재배치가 상수 풀(.LCPI)뿐.
#       스택 접근은 black_box 포인터 슬롯 — `mov %r,off(%rsp)` → `lea off(%rsp),%r` →
#       `mov off(%rsp),%r` 가 연달아 나오는 세 줄 — 뿐이다. 그 밖의 스택 접근(= 선 값·상태·
#       라운드키의 spill)이 하나라도 있으면 FAIL.
#   (2) 구동 함수 4 개: 재배치 대상은 말단 함수와 memset 뿐 (표·다른 호출 없음), 상태를 직접
#       계산하는 논리·시프트 명령 0 (있으면 상태가 callee-saved 레지스터에 실려 말단 함수의
#       `push` 로 소거되지 않는 스택에 남을 수 있다), 색인 메모리 접근 0, 조건 분기는
#       crypt_impl 0 개 / round_keys_into 는 공개 길이에 대한 것 ≤ 8 개.
#       스택: 적재는 이 함수가 GPR 로 저장한 슬롯(포인터·길이)·스택 인자에서만. xmm 적재는
#       곧바로 출력 포인터에 저장하는 경우(결과 복사)만. xmm 으로 쓴 바이트는 전부 뒤에서
#       0 저장으로 덮인다. 0 저장 바이트 수 ≥ 상태 16 + 작업 버퍼 320 (+ 키 스케줄은 W 64).
#   (3) S-box 표 부재: release rlib 의 어떤 섹션에도 SB2 / SB_INV2 의 첫 16 바이트가 없고,
#       SB1 / SB_INV1 (= AES S-box) 바이트열이 든 섹션이 있더라도 이름에 `aria` 가 든 함수가
#       그것을 재배치로 참조하지 않는다.
#
# 검사하지 **않는** 것 (OK 가 아래의 부재를 뜻하지 않는다)
#   - 레지스터(범용·xmm) 잔류값. 블록 출력·KL 복사는 xmm0 을 거친다.
#   - black_box 슬롯에 남는 **포인터** (키 주소 — 비밀 아님).
#   - 말단 함수의 `push` 가 저장하는 호출자 레지스터: (2) 가 구동 함수 쪽에서 막는다.
#     `crypt_impl` 자신의 `push` 가 저장하는 **그 호출자**(모드 함수)의 레지스터는 보지 않는다.
#   - `AriaKey*::new` / `AriaDecKeys::new` 의 반환 뒤 사본 → check_key_schedule_residue.sh.
#   - `invert_round_keys_into` (바이트 XOR 확산층) 의 spill, 운용모드 함수 (core::aes 의 제네릭).
#   - 16 바이트보다 짧게 쪼개진 표, 실행 시 만들어지는 표, `--features kcavp` 빌드,
#     debug 빌드, cdylib 이미지, x86_64 외 아키텍처 (aarch64 는 check_aarch64.sh —
#     그 스크립트는 ARIA 말단 함수의 spill 을 보지 않는다).
#   - 제어 흐름: "뒤에서" 는 주소 순서로 근사한다.
#   - 실제 타이밍. 기계어의 모양만 본다.
#
# 가드 회귀 시험 (셸 테스트 하네스가 없어 수동 실행 — 버릴 사본에서 `CARGO_TARGET_DIR=<다른
# 디렉터리>` 로. 2026-12 7차, rustc 1.97.0 에서 아래 14 가지가 각각 exit 1, 변이 없는 사본은 exit 0):
#   - sbox16 의 black_box 3 개 중 하나만 삭제 (세 경우)      → sbox16 스택 접근 20 / 26 / 12 개
#   - sbox16 의 black_box 3 개 모두 삭제                      → black_box 슬롯 없음 (양성 대조)
#   - sbox16 의 선을 호출자 버퍼 대신 지역 배열에             → sbox16 스택 접근 32 개
#   - sbox16 / link_odd_even 을 `#[inline(always)]` 로        → 심볼 없음 + 구동 함수 직접 연산
#   - load_here 의 black_box 삭제 (인자 승격)                 → round_keys_into 스택 접근 10 개, C1 소실
#   - crypt_impl 의 작업 버퍼를 `Zeroizing` 없이              → 0 저장 16 바이트 (최소 336)
#   - crypt_impl 끝에 `st[0] ^= st[1].rotate_left(7)`          → 구동 함수 직접 연산 2 개
#   - round_keys_into 의 회전·XOR 을 말단 함수 없이 직접      → 심볼 없음 + 직접 연산 80 개
#   - exit_odd 에 `out[0] = SB2[out[0]]` (표를 non-test 로)    → 색인 메모리 접근 + SB2 바이트열
#   - invert_round_keys_into 에 `SB1[..]` 조회                 → ARIA 함수가 SB1 표 참조
#
# 심볼을 못 찾으면 FAIL. 툴체인(`rustc --version`)이나 최적화 옵션이 바뀌면 반드시 재실행.
# FAIL 이면 disassembly 부터 볼 것 — rustc 가 같은 소거를 다른 모양으로
# 냈을 수 있다.
#
# 사용: ./scripts/check_aria_ct.sh
# 종료코드 0 = 클린, 1 = 회귀 감지 또는 검사 불가 (fail-closed).

set -uo pipefail
cd "$(dirname "$0")/.."

if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  echo "FAIL: CARGO_BUILD_TARGET=${CARGO_BUILD_TARGET} 설정됨 — 본 가드는 호스트 빌드만 검사한다."
  exit 1
fi

# x86-64 AT&T disassembly 전용 매처다 — 검증할 수 없는 호스트에서는 거부한다.
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
case "$HOST" in
  x86_64-*) ;;
  *) echo "FAIL: 호스트 '${HOST}' 는 본 가드가 검증할 수 없는 아키텍처 (x86_64 전용 매처)."
     exit 1 ;;
esac

echo "[*] release 빌드 (opt-level=3) ..."
cargo build --release --quiet 2>/dev/null || { echo "FAIL: 빌드 실패"; exit 1; }

TD="$(cargo metadata --format-version 1 --no-deps 2>/dev/null \
      | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
[ -n "$TD" ] || { echo "FAIL: cargo metadata 에서 target_directory 를 얻지 못함"; exit 1; }
LIB="$TD/release/libcrypto_module.rlib"
[ -f "$LIB" ] || { echo "FAIL: 산출물 없음: $LIB"; exit 1; }
STALE="$(find src build.rs Cargo.toml -newer "$LIB" \( -name '*.rs' -o -name Cargo.toml \) | head -1)"
[ -z "$STALE" ] || { echo "FAIL: 오래된 rlib — ${STALE} 가 ${LIB} 보다 새롭다"; exit 1; }
echo "[*] 검사 대상: $LIB"

REL="$(mktemp)"; SEC="$(mktemp)"
trap 'rm -f "$REL" "$SEC"' EXIT
objdump -d -r -C --no-show-raw-insn "$LIB" 2>/dev/null > "$REL"
[ -s "$REL" ] || { echo "FAIL: objdump 출력 없음 (objdump 부재?)"; exit 1; }

# 데이터 섹션(.rodata* / .data* — 상수 표가 놓이는 곳)의 내용을 섹션마다 한 줄의 hex 문자열로
# 편다: "<섹션 이름> <hex...>". 코드·메타데이터 섹션은 건너뛴다 (.rmeta 는 수 MB).
objdump -s "$LIB" 2>/dev/null | awk '
  /^Contents of section / {
    if (sec != "") print sec, hex
    sec = $4; sub(/:$/, "", sec); hex = ""
    if (sec !~ /^\.(l?rodata|l?data)/) sec = ""
    next
  }
  sec != "" && match($0, /^ [0-9a-f]+ /) { h = substr($0, RLENGTH + 1, 35); gsub(/ /, "", h); hex = hex h }
  END { if (sec != "") print sec, hex }' > "$SEC"
[ -s "$SEC" ] || { echo "FAIL: objdump -s 출력 없음"; exit 1; }

SFX='(::h[0-9a-f]+)?(\\.llvm\\.[0-9]+)?>:$'
body() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/{f=($0 ~ pat)} f{print}' "$REL"; }

fail=0

# ---------------------------------------------------------------------------------------------
# (1) 말단 함수
# 출력: jcc call rip idx bad bb nrel badrel n
LEAF_AWK='
  /R_X86_64_/ { nrel++; if ($0 !~ /R_X86_64_PC32[ \t]+\.LCPI/) badrel++; next }
  /^[ \t]+[0-9a-f]+:[ \t]/ {
    ins = $0; sub(/^[ \t]+[0-9a-f]+:[ \t]+/, "", ins); sub(/[ \t]+#.*$/, "", ins); sub(/[ \t]+$/, "", ins)
    I[++n] = ins
  }
  END {
    for (i = 1; i <= n; i++) {
      ins = I[i]
      if (ins ~ /^j[a-z]+ / && ins !~ /^jmp /) jcc++
      if (ins ~ /^call/) calls++
      if (ins ~ /\(%rip\)/) rip++
      if (ins ~ /\([^)]*,[^)]*\)/ && ins !~ /^lea /) idx++   # lea 는 메모리에 접근하지 않는다 (덧셈·시프트)
      if (ins ~ /^(push|pop) /) continue
      if (ins !~ /\(%rsp/) continue
      # black_box 포인터 슬롯: 저장 → lea → 적재 가 연달아.
      if (ins ~ /^mov +%r[a-z0-9]+,-?(0x[0-9a-f]+)?\(%rsp\)$/) {
        off = ins; sub(/^mov +%r[a-z0-9]+,/, "", off)
        a = I[i + 1]; b = I[i + 2]
        if (a ~ /^lea +/ && b ~ /^mov +/) {
          sub(/^lea +/, "", a); sub(/^mov +/, "", b)
          if (index(a, off ",%r") == 1 && index(b, off ",%r") == 1) { bb++; i += 2; continue }
        }
      }
      bad++
    }
    print jcc + 0, calls + 0, rip + 0, idx + 0, bad + 0, bb + 0, nrel + 0, badrel + 0, n + 0
  }'

check_leaf() { # $1 = 함수 이름, $2 = sbox|linear
  local B out jcc calls rip idx bad bb nrel badrel n
  B="$(body "<crypto_module::core::aria::${1}${SFX}")"
  if [ -z "$B" ]; then
    echo "FAIL: aria::${1} 심볼을 찾지 못함 — 검사 불가 (이름 변경/인라인?)"; fail=1; return
  fi
  out="$(printf '%s\n' "$B" | awk "$LEAF_AWK")"
  read -r jcc calls rip idx bad bb nrel badrel n <<< "$out"
  if [ "$n" -lt 10 ]; then
    echo "FAIL: aria::${1} 본문이 ${n} 명령뿐 — 매처가 동작하지 않는다"; fail=1
  elif [ "$jcc" -ne 0 ]; then
    echo "FAIL: aria::${1} 에 조건 분기 ${jcc} 개 (허용 0)"; fail=1
  elif [ "$calls" -ne 0 ]; then
    echo "FAIL: aria::${1} 에 call ${calls} 개 — 말단 함수가 아니다"; fail=1
  elif [ "$idx" -ne 0 ]; then
    echo "FAIL: aria::${1} 에 색인 레지스터를 쓰는 메모리 접근 ${idx} 개 — 표 조회로 되돌아갔는지 확인"; fail=1
  elif [ "$2" = sbox ] && { [ "$rip" -ne 0 ] || [ "$nrel" -ne 0 ]; }; then
    echo "FAIL: aria::${1} 에 rip 상대 접근 ${rip} 개 / 재배치 ${nrel} 개 — 표 조회로 되돌아갔는지 확인"; fail=1
  elif [ "$badrel" -ne 0 ]; then
    echo "FAIL: aria::${1} 에 상수 풀(.LCPI) 밖 재배치 ${badrel} 개"; fail=1
  elif [ "$2" = sbox ] && [ "$bb" -lt 1 ]; then
    echo "FAIL: aria::${1} 에서 black_box 포인터 슬롯을 찾지 못함 — 스택 검사 매처가 동작하지 않는다 (양성 대조)"; fail=1
  elif [ "$bad" -ne 0 ]; then
    echo "FAIL: aria::${1} 에 허용되지 않은 스택 접근 ${bad} 개 — 상태·키 의존 값이 소거되지 않는 스택에 남는다"; fail=1
  else
    echo "[OK] aria::${1}: 조건 분기 0, 표 조회 0, 스택 spill 0 (black_box 슬롯 ${bb} 개, ${n} 명령)"
  fi
}

check_leaf sbox16 sbox
for f in enter_odd enter_even link_odd_even link_even_odd leave_even exit_odd exit_even round_key_xor_rot; do
  check_leaf "$f" linear
done

# ---------------------------------------------------------------------------------------------
# (2) 구동 함수
# 출력: jcc idx nop badrel nsbox nleaf badstk unwiped zbytes frame n
DRIVER_AWK='
  function hexv(s,    v, i, c, neg) {   # "0x1a8" / "-0x8" / "" → 정수
    if (s == "") return 0
    neg = 0; if (substr(s, 1, 1) == "-") { neg = 1; s = substr(s, 2) }
    sub(/^0x/, "", s); v = 0
    for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)) - 1; v = v * 16 + c }
    return neg ? -v : v
  }
  function rspoff(s,    t) {            # "... 0x48(%rsp) ..." 의 변위
    t = s; sub(/\(%rsp\).*/, "", t); sub(/.*[ ,]/, "", t); return hexv(t)
  }
  /R_X86_64_/ {
    if ($0 ~ ("R_X86_64_[A-Z0-9]+[ \t]+(\\.text\\.[A-Za-z0-9_]*[0-9]|<?crypto_module::core::aria::)sbox16>?(\\.llvm\\.[0-9]+)?-0x4$")) nsbox++
    if ($0 ~ ("R_X86_64_[A-Z0-9]+[ \t]+(\\.text\\.[A-Za-z0-9_]*[0-9]|<?crypto_module::core::aria::)(" leaves ")>?(\\.llvm\\.[0-9]+)?-0x4$")) { nleaf++; next }
    if ($0 ~ /R_X86_64_[A-Z0-9]+[ \t]+memset-0x4$/) next
    badrel++; next
  }
  /^[ \t]+[0-9a-f]+:[ \t]/ {
    ins = $0; sub(/^[ \t]+[0-9a-f]+:[ \t]+/, "", ins); sub(/[ \t]+#.*$/, "", ins); sub(/[ \t]+$/, "", ins)
    I[++n] = ins
  }
  END {
    frame = 8
    for (i = 1; i <= n; i++) {
      if (I[i] ~ /^push /) frame += 8
      if (I[i] ~ /^sub +\$0x[0-9a-f]+,%rsp$/) { t = I[i]; sub(/^sub +\$/, "", t); sub(/,%rsp$/, "", t); frame += hexv(t); break }
    }
    for (i = 1; i <= n; i++) {
      ins = I[i]
      if (ins ~ /^j[a-z]+ / && ins !~ /^jmp /) jcc++
      if (ins ~ /\([^)]*,[^)]*\)/ && ins !~ /^lea /) idx++   # lea 는 메모리에 접근하지 않는다 (덧셈·시프트)
      if (ins ~ /^(v?p?(and|or|xor)[a-z]*|shld|shrd|shr|sar|rol|ror|not|neg|i?mul)[a-z]* / \
          && ins !~ /^v?p?xor[a-z]* +(%[a-z0-9]+),(%[a-z0-9]+)$/) nop++
      if (ins ~ /^v?p?xor[a-z]* +(%[a-z0-9]+),(%[a-z0-9]+)$/) {   # 같은 레지스터끼리만 허용 (0 만들기)
        a = ins; sub(/^[a-z]+ +/, "", a); split(a, r, ",")
        ra = r[1]; rb = r[2]; sub(/^%[er]/, "%", ra); sub(/^%[er]/, "%", rb)
        if (ra != rb) nop++
      }
      if (ins ~ /^(push|pop) /) continue
      if (ins !~ /\(%rsp/) continue
      if (ins ~ /^lea +-?(0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/) continue
      if (ins ~ /^mov[bwlq] +\$0x0,-?(0x[0-9a-f]+)?\(%rsp\)$/) {
        sz = substr(ins, 4, 1); w = (sz == "b") ? 1 : (sz == "w") ? 2 : (sz == "l") ? 4 : 8
        o = rspoff(ins); for (k = 0; k < w; k++) { if (!((o + k) in zat)) zbytes++; zat[o + k] = i }
        continue
      }
      if (ins ~ /^mov +%r[a-z0-9]+,-?(0x[0-9a-f]+)?\(%rsp\)$/) { gst[rspoff(ins)] = 1; continue }
      if (ins ~ /^mov +-?(0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/) {
        o = rspoff(ins); if (!((o in gst) || o >= frame)) badstk++
        continue
      }
      if (ins ~ /^cmp[lq]? +\$0x[0-9a-f]+,-?(0x[0-9a-f]+)?\(%rsp\)$/) {
        o = rspoff(ins); if (!(o in gst)) badstk++
        continue
      }
      if (ins ~ /^(movaps|movups|movdqa|movdqu) +%xmm[0-9]+,-?(0x[0-9a-f]+)?\(%rsp\)$/) {
        o = rspoff(ins); for (k = 0; k < 16; k++) xat[o + k] = i
        continue
      }
      if (ins ~ /^(movaps|movups|movdqa|movdqu) +-?(0x[0-9a-f]+)?\(%rsp\),%xmm[0-9]+$/) {
        # 결과 복사만: 바로 다음 명령이 스택이 아닌 곳으로의 저장.
        if (I[i + 1] ~ /^(movaps|movups|movdqa|movdqu) +%xmm[0-9]+,-?(0x[0-9a-f]+)?\(%r[a-z0-9]+\)$/ && I[i + 1] !~ /\(%rsp\)/) continue
        badstk++; continue
      }
      badstk++
    }
    for (b in xat) if (!((b in zat) && zat[b] > xat[b])) unwiped++
    print jcc + 0, idx + 0, nop + 0, badrel + 0, nsbox + 0, nleaf + 0, badstk + 0, unwiped + 0, zbytes + 0, frame + 0, n + 0
  }'

check_driver() { # $1 = 표시명, $2 = 심볼 정규식, $3 = 허용 말단 함수, $4 = 허용 분기 수, $5 = 최소 sbox16 호출, $6 = 최소 0 저장 바이트
  local B out jcc idx nop badrel nsbox nleaf badstk unwiped zbytes frame n
  B="$(body "$2")"
  if [ -z "$B" ]; then
    echo "FAIL: ${1} 심볼을 찾지 못함 — 검사 불가 (이름 변경/인라인?)"; fail=1; return
  fi
  out="$(printf '%s\n' "$B" | awk -v leaves="$3" "$DRIVER_AWK")"
  read -r jcc idx nop badrel nsbox nleaf badstk unwiped zbytes frame n <<< "$out"
  if [ "$nleaf" -lt 1 ]; then
    echo "FAIL: ${1} 에서 말단 함수 재배치를 하나도 찾지 못함 — 재배치 매처가 동작하지 않는다 (양성 대조)"; fail=1
  elif [ "$badrel" -ne 0 ]; then
    echo "FAIL: ${1} 에 말단 함수·memset 외의 재배치 ${badrel} 개 — 표/다른 호출이 생겼는지 확인"; fail=1
  elif [ "$nsbox" -lt "$5" ]; then
    echo "FAIL: ${1} 의 sbox16 호출 ${nsbox} 개 (최소 ${5}) — 회로가 인라인되었거나 쓰이지 않는다"; fail=1
  elif [ "$jcc" -gt "$4" ]; then
    echo "FAIL: ${1} 에 조건 분기 ${jcc} 개 (허용 ${4})"; fail=1
  elif [ "$idx" -ne 0 ]; then
    echo "FAIL: ${1} 에 색인 레지스터를 쓰는 메모리 접근 ${idx} 개"; fail=1
  elif [ "$nop" -ne 0 ]; then
    echo "FAIL: ${1} 가 값을 직접 계산한다 (논리·시프트 명령 ${nop} 개) — 말단 함수가 인라인되었는지 확인"; fail=1
  elif [ "$badstk" -ne 0 ]; then
    echo "FAIL: ${1} 에 허용되지 않은 스택 접근 ${badstk} 개 — 상태·키의 사본이 스택에 생겼는지 확인"; fail=1
  elif [ "$unwiped" -ne 0 ]; then
    echo "FAIL: ${1} 가 xmm 으로 쓴 스택 ${unwiped} 바이트가 뒤에서 0 으로 덮이지 않는다"; fail=1
  elif [ "$zbytes" -lt "$6" ]; then
    echo "FAIL: ${1} 의 스택 0 저장 ${zbytes} 바이트 (최소 ${6}) — 상태·작업 버퍼 소거 확인"; fail=1
  else
    echo "[OK] ${1}: sbox16 호출 ${nsbox} 개, 말단 재배치 ${nleaf} 개, 조건 분기 ${jcc} 개, 직접 연산 0, 소거 ${zbytes} 바이트"
  fi
}

BLOCK_LEAVES='enter_odd|sbox16|link_odd_even|link_even_odd|leave_even'
for m in 13 15 17; do
  # 라운드 수 = m - 1. 전부 펼쳐지면 sbox16 호출이 그만큼, 루프로 남아도 4 개 이상.
  check_driver "aria::crypt_impl::<${m}>" "<crypto_module::core::aria::crypt_impl::<${m}>${SFX}" \
    "$BLOCK_LEAVES" 1 4 336
done
check_driver "aria::round_keys_into" "<crypto_module::core::aria::round_keys_into${SFX}" \
  'enter_odd|enter_even|sbox16|exit_odd|exit_even|round_key_xor_rot' 8 3 400

# (0) 분기 매처 양성 대조: round_keys_into 는 라운드키 개수(공개)에 대한 분기를 반드시 가진다.
n_ctl="$(body "<crypto_module::core::aria::round_keys_into${SFX}" | grep -E '^\s+[0-9a-f]+:\s+j[a-z]+ ' | grep -cvE '\sjmp ' || true)"
if [ "${n_ctl:-0}" -lt 1 ]; then
  echo "FAIL: 양성 대조 — round_keys_into 에서 조건 분기를 찾지 못함 (분기 매처가 동작하지 않는다)"; fail=1
else
  echo "[OK] 양성 대조: round_keys_into 조건 분기 ${n_ctl} 개 (공개 길이)"
fi

# ---------------------------------------------------------------------------------------------
# (3) S-box 표 부재
find_sig() { awk -v sig="$1" 'index($2, sig) > 0 { print $1 }' "$SEC" | sort -u; }
# 양성 대조: 키 스케줄 상수 C1 (RFC 5794 §2.3.1) 은 반드시 .rodata 에 있다.
if [ -z "$(find_sig 517cc1b727220a94fe13abe8fa9a6ee0)" ]; then
  echo "FAIL: 양성 대조 — ARIA 상수 C1 바이트열을 어떤 섹션에서도 찾지 못함 (섹션 매처가 동작하지 않는다)"; fail=1
else
  SB2_SEC="$(find_sig e24e54fc94c24acc620d6a463c4d8bd1; find_sig 3068991b87b921785039dbe17209623c)"
  SB1_SEC="$(find_sig 637c777bf26b6fc53001672bfed7ab76; find_sig 52096ad53036a538bf40a39e81f3d7fb)"
  if [ -n "$SB2_SEC" ]; then
    echo "FAIL: SB2 / SB_INV2 표 바이트열이 rlib 에 있다:"; printf '%s\n' "$SB2_SEC" | sed 's/^/      /'; fail=1
  else
    aria_users=""
    if [ -n "$SB1_SEC" ]; then
      aria_users="$(printf '%s\n' "$SB1_SEC" | awk '
        NR == FNR { if ($0 != "") secs[$0] = 1; next }
        /^[0-9a-f]+ <.*>:$/ { fn = $0; next }
        /R_X86_64_/ { for (s in secs) if (index($0, s "-") > 0 || index($0, s "+") > 0) { if (fn ~ /aria/) print fn } }' - "$REL" | sort -u)"
    fi
    if [ -n "$aria_users" ]; then
      echo "FAIL: ARIA 함수가 SB1 / SB_INV1 표를 참조한다:"; printf '%s\n' "$aria_users" | sed 's/^/      /'; fail=1
    else
      n_sb1=0; [ -n "$SB1_SEC" ] && n_sb1="$(printf '%s\n' "$SB1_SEC" | wc -l | tr -d ' ')"
      echo "[OK] S-box 표: SB2 / SB_INV2 바이트열 없음, SB1 / SB_INV1 바이트열 섹션 ${n_sb1} 개 — ARIA 의 참조 0 개 (양성 대조: C1 발견)"
    fi
  fi
fi

if [ "$fail" -eq 0 ]; then
  echo "[OK] ARIA 표 없는 구현 유지 — 말단 9 개·구동 4 개 (검사 범위는 스크립트 머리말 참조)."
  exit 0
fi
echo
echo "조치: disassembly 로 먼저 확인하라 (objdump -dr -C --no-show-raw-insn $LIB)."
echo " - '스택 접근' / '표 조회': src/core/aria.rs 의 sbox16 · load_here 의 core::hint::black_box 가"
echo "   남아 있는지, 말단 함수가 #[inline(never)] 인지, 구동 함수가 상태를 직접 계산하지 않는지."
echo " - '심볼을 찾지 못함' / '양성 대조': 코드 결함이 아니라 가드가 검사 대상을 잃은 것 — 인라인"
echo "   경계나 objdump 출력 형식이 바뀌었는지 확인하고 본 스크립트를 갱신하라."
exit 1
