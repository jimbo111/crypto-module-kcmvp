#!/usr/bin/env bash
# HMAC / KBKDF / SHA-2 스택 잔류물 회귀 검사 — **컴파일된 기계어** 수준.
#
# 배경 (2026-12 리뷰 HMK-1..5): 소스상 `k_prime.zeroize()` 가 있어도 컴파일러가
# K'(원시 HMAC 키) 를 xmm 레지스터에 보관했다가 `update()` 호출을 넘기려고
# **소스에 없는 spill 슬롯**에 저장하면 그 슬롯은 아무도 소거하지 않는다.
# 또 컨텍스트를 by-value 로 넘기면(`finalize(self)`) memcpy 된 사본만 Drop 으로
# 소거되고 원본(K'^opad 포함)은 호출자 프레임에 남는다. 둘 다 소스 리뷰·단위
# 테스트로는 보이지 않고 disassembly 로만 드러난다.
#
# 검사 항목
#   (a) 키 설정 함수(`HmacSha{256,512}::init_in_place`, 없으면 `::new`):
#       첫 `ShaNNN::update` 호출 이전에 xmm 레지스터를 OFF(%rsp) 에 저장했다면
#       그 16 byte 전체가 **이후** `mov{b,w,l,q} $0x0,OFF(%rsp)` 로 덮여야 한다.
#       `::new` 는 by-value 반환이라 컨텍스트가 프레임에 놓였다가 반환 슬롯으로
#       복사된다 → init 호출 이후 첫 `ret` 이전에 그 지역 사본(패드 + 해시 상태)이
#       휘발성 소거되어야 하고, 그 컨텍스트를 원본으로 하는 memcpy 는 1 회 이하,
#       목적지는 스택이 아니어야 한다 (반환 슬롯).
#   (b) `hmac_sha256` / `hmac_sha512` / `kbkdf_counter_hmac_sha256`:
#       상수 크기(≥ 64 byte) memcpy 금지, 4 연속 이상 xmm 스택→스택 복사 금지,
#       (모두 `init_in_place` 호출 이후 구간 — 그 전의 빈 컨텍스트는 비밀이 아님)
#       by-value `finalize` 호출 금지, 그리고 **양성 조건** — `finalize_in_place`
#       호출이 `ret` 에 도달하는 경로 위(= unwind 정리 블록이 아닌 곳)에 있고, 그
#       함수가 첫 `ret` 이전에 패드를 소거한다.
#   (h) `sha224/256/384/512` 일회성 함수: by-value `finalize` 호출 금지,
#       `ret` 에 도달하는 경로 위의 `finalize_in_place` 호출, 그 함수가 상태를 소거.
#   (c) `--features kcavp` 빌드의 `HmacSha{256,512}::verify`: finalize 호출과 최종
#       `cmov`/`setcc` 사이에 조건 분기 없음 (ct_eq 가 조기 종료로 컴파일되지 않음).
#       단, 즉시값 상한 `cmp` 직후의 역방향 분기(고정 횟수 소거 루프)는 제외.
#
# 앵커(심볼, update/finalize 호출, 소거 시퀀스, cmov/setcc)를 **찾지 못하면 FAIL**
# 이다 — 함수가 인라인되어 사라진 경우 포함. 오프셋은 하드코딩하지 않고
# disassembly 에서 유도한다.
#
# 이 스크립트가 **검사하지 않는 것** (OK 가 아래 항목의 부재를 뜻하지 않는다):
#   - 레지스터(xmm/GPR) 잔류값, red-zone, GPR 을 통한 spill (`mov %rax,OFF(%rsp)`)
#   - x86_64 이외 타깃, AT&T 표기 이외의 objdump 출력
#   - cdylib 이미지(`libcrypto_module.so`) — rlib 오브젝트만 본다 (LTO/링크 후 차이)
#   - mac/kbkdf/hash 밖의 호출자 (`src/core/integrity.rs` 는 제자리 API 로 전환했으나
#     이 스크립트가 그 호출부 기계어를 보지는 않는다).
#   - 제어 흐름: 호출의 정상 경로 여부만 분기를 따라 검사한다. 그 밖의 "이후"/"이전"
#     (소거가 저장보다 뒤인지 등)은 주소 순서로 근사한다 (기본 블록 재배치에 취약).
#
# 사용: ./scripts/check_hmac_residue.sh
#   환경변수 HMAC_ASM_DEFAULT / HMAC_ASM_KCAVP 에 `objdump -dr -C --no-show-raw-insn`
#   결과 파일을 주면 빌드를 생략한다 (공유 target 디렉터리에서 스냅샷 검사용).
# 종료코드 0 = 클린, 1 = 회귀 감지 또는 검사 불가.
# 툴체인이 바뀌면 (`rustc --version`) 반드시 재실행할 것.

set -uo pipefail
cd "$(dirname "$0")/.." 2>/dev/null || true

# x86-64 AT&T disassembly 전용 매처다. 다른 아키텍처에서는 심볼은 찾아도 패턴이 하나도 맞지 않아
# 검사가 공허하게 통과하거나 엉뚱하게 실패한다 — 검증할 수 없는 호스트에서는 거부한다
# (check_ct_scalar_mul.sh / check_kex_residue.sh 와 같은 규칙. aarch64 는 check_aarch64.sh).
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
case "$HOST" in
  x86_64-*) ;;
  *) echo "FAIL: 호스트 '${HOST}' 는 본 가드가 검증할 수 없는 아키텍처 (x86_64 전용 매처)."
     exit 1 ;;
esac

TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT

dump() { # $1 = rlib, $2 = 출력
  objdump -dr -C --no-show-raw-insn "$1" 2>/dev/null > "$2"
  [ -s "$2" ] || { echo "FAIL: objdump 출력 없음 ($1)"; exit 1; }
}

if [ -n "${HMAC_ASM_DEFAULT:-}" ] && [ -n "${HMAC_ASM_KCAVP:-}" ]; then
  DEF="$HMAC_ASM_DEFAULT"; KC="$HMAC_ASM_KCAVP"
  [ -s "$DEF" ] && [ -s "$KC" ] || { echo "FAIL: 지정한 disassembly 파일 없음"; exit 1; }
else
  TDIR="${CARGO_TARGET_DIR:-target}"
  LIB="$TDIR/release/libcrypto_module.rlib"
  echo "[*] release 빌드 (기본 feature) ..."
  cargo build --release --lib --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }
  DEF="$TMPD/default.asm"; dump "$LIB" "$DEF"
  echo "[*] release 빌드 (--features kcavp) ..."
  cargo build --release --features kcavp --lib --quiet 2>/dev/null || { echo "빌드 실패(kcavp)"; exit 1; }
  KC="$TMPD/kcavp.asm"; dump "$LIB" "$KC"
  # 기본 feature 산출물로 되돌려 둔다.
  cargo build --release --lib --quiet 2>/dev/null || true
fi

fail=0
bad()  { echo "FAIL: $*"; fail=1; }
good() { echo "[OK] $*"; }

# 심볼 본문 추출: $1 = asm 파일, $2 = 헤더 라인 awk 정규식. 동일 심볼이 여러 번
# 나오면(중복 인스턴스) 첫 번째만.
sym_body() {
  awk -v pat="$2" '
    /^[0-9a-f]+ <.*>:$/ { if (f) exit; f = ($0 ~ pat) }
    f { print }' "$1"
}
SFX='(::h[0-9a-f]+)?(\\.llvm\\.[0-9]+)?>:$'

# 본문에서 패턴이 처음 나오는 라인 번호 (없으면 0).
first_line() { awk -v pat="$2" '$0 ~ pat { print NR; f=1; exit } END { if (!f) print 0 }' "$1"; }

# ---------------------------------------------------------------------------
# xmm 스택 저장/적재가 이후에 소거되는지 검사.
#   $1 = 본문 파일, $2 = "store" | "load", $3 = 시작 라인, $4 = 끝 라인(포함)
#   출력: 소거되지 않은 접근 라인들 (없으면 빈 출력)
# ---------------------------------------------------------------------------
unwiped_xmm() {
  awk -v mode="$2" -v lo="$3" -v hi="$4" '
    function hexv(s,   n, i, c, d) {
      n = 0; s = tolower(s); sub(/^0x/, "", s)
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1); d = index("0123456789abcdef", c) - 1; n = n * 16 + d
      }
      return n
    }
    function off_of(op,   s) { # "0x40(%rsp)" | "(%rsp)" | "-0x8(%rsp)"
      s = op; sub(/\(%rsp\).*/, "", s)
      if (s == "") return 0
      if (substr(s, 1, 1) == "-") return -hexv(substr(s, 2))
      return hexv(s)
    }
    { line[NR] = $0 }
    END {
      # 1) 영(0) 즉시값 저장 수집: wipe[오프셋] = 그 저장이 나온 마지막 라인
      for (i = 1; i <= NR; i++) {
        if (match(line[i], /mov[bwlq] +\$0x0,(-?0x[0-9a-f]+)?\(%rsp\)/)) {
          s = substr(line[i], RSTART, RLENGTH)
          w = substr(s, 4, 1); n = (w == "b") ? 1 : (w == "w") ? 2 : (w == "l") ? 4 : 8
          sub(/^mov[bwlq] +\$0x0,/, "", s); o = off_of(s)
          for (k = 0; k < n; k++) if (!((o + k) in wipe) || wipe[o + k] < i) wipe[o + k] = i
        }
      }
      # 1b) 0 으로 만든 레지스터 추적: `xorps %xmmN,%xmmN` 뒤 그 레지스터를 다시 쓰기 전까지의
      #     저장은 0 초기화이지 비밀이 아니다 (rustc 가 `[0u8; N]` 초기화를 이 형태로 낸다 —
      #     2026-12 실측). 다른 명령이 그 레지스터를 목적지로 쓰거나 call 을 만나면 해제.
      for (i = 1; i <= NR; i++) {
        if (line[i] ~ /[ \t]call/) { delete zreg }
        else if (match(line[i], /(xorps|xorpd|pxor) +%xmm[0-9]+,%xmm[0-9]+/)) {
          t = substr(line[i], RSTART, RLENGTH); sub(/^[a-z]+ +/, "", t); split(t, rr, ",")
          if (rr[1] == rr[2]) zreg[rr[1]] = 1; else delete zreg[rr[2]]
        } else if (match(line[i], /,%xmm[0-9]+[ \t]*$/)) {
          t = substr(line[i], RSTART + 1, RLENGTH - 1); gsub(/[ \t]/, "", t); delete zreg[t]
        }
        if (match(line[i], /(mov[au]ps|movdq[au]|mov[au]pd) +%xmm[0-9]+,/)) {
          t = substr(line[i], RSTART, RLENGTH); sub(/^[a-z]+ +/, "", t); sub(/,$/, "", t)
          if (t in zreg) zstore[i] = 1
        }
      }
      # 2) 대상 접근 검사
      for (i = lo; i <= hi && i <= NR; i++) {
        hit = 0
        if (mode == "store" && (i in zstore)) continue
        if (mode == "store" && match(line[i], /(mov[au]ps|movdq[au]|mov[au]pd) +%xmm[0-9]+,(-?0x[0-9a-f]+)?\(%rsp\)/)) {
          s = substr(line[i], RSTART, RLENGTH); sub(/^[a-z]+ +%xmm[0-9]+,/, "", s); hit = 1
        } else if (mode == "load" && match(line[i], /[a-z]+ +(-?0x[0-9a-f]+)?\(%rsp\),%xmm[0-9]+/)) {
          s = substr(line[i], RSTART, RLENGTH); sub(/^[a-z]+ +/, "", s); hit = 1
        }
        if (!hit) continue
        o = off_of(s); ok = 1
        for (k = 0; k < 16; k++) if (!((o + k) in wipe) || wipe[o + k] <= i) { ok = 0; break }
        if (!ok) print line[i]
      }
    }' "$1"
}

# 바이트 배열의 휘발성 소거가 [$2 라인 이후, 그 뒤 첫 ret 이전] 에 있는지.
#   $1 = 본문, $2 = 시작 라인(0 = 처음부터), $3 = 최소 바이트 수
#   형태 1: 펼쳐진 `movb $0x0,OFF(base)` 가 $3 개 이상
#   형태 2: 인덱스 루프 `movb $0x0,OFF(base,idx,1)` + 직후 `cmp $0x<$3>,%reg` (zeroize 의 루프 형태)
#   출력: "unrolled:<n>" | "loop" | "none:<n>"
byte_wipe_form() {
  awk -v lo="$2" -v need="$3" '
    BEGIN { needhex = sprintf("%x", need) }
    NR <= lo { next }
    /^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { exit }
    /movb +\$0x0,(-?0x[0-9a-f]+)?\(%r[a-z0-9]+,%r[a-z0-9]+,1\)/ { idx = NR; next }
    /movb +\$0x0,/ { n++ }
    { if (idx && NR - idx <= 8 && match($0, /cmp +\$0x[0-9a-f]+,%r/)) {
        v = substr($0, RSTART, RLENGTH); sub(/^cmp +\$0x/, "", v); sub(/,%r$/, "", v)
        if (v == needhex) loop = 1 } }
    END { if (n >= need) print "unrolled:" n; else if (loop) print "loop"; else print "none:" (n + 0) }' "$1"
}

# (a) ------------------------------------------------------------------------
check_key_setup() { # $1 = 표시명, $2 = HMAC 타입, $3 = 해시 타입, $4 = 블록 바이트
  local name="$1" hm="$2" hs="$3" B N U nupd bad_lines w
  B="$TMPD/a.$hm.body"; N="$TMPD/a.$hm.new"
  sym_body "$KC" "mac::${hm}>::new${SFX}" > "$N"
  if [ ! -s "$N" ]; then bad "(a) ${name}::new 심볼을 찾지 못함 (kcavp 빌드)"; return; fi
  sym_body "$KC" "mac::${hm}>::init_in_place${SFX}" > "$B"
  local setup="init_in_place"
  if [ ! -s "$B" ]; then cp "$N" "$B"; setup="new"; fi

  nupd="$(first_line "$B" "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::${hs}>::update[-+]")"
  if [ "$nupd" -eq 0 ]; then
    bad "(a) ${name}::${setup} 에서 ${hs}::update 호출을 찾지 못함 — 검사 불가 (인라인?)"; return
  fi
  w="$(grep -cE 'mov[bwlq] +\$0x0,(-?0x[0-9a-f]+)?\(%rsp\)' "$B" || true)"
  if [ "$w" -eq 0 ]; then
    bad "(a) ${name}::${setup} 에 스택 소거 시퀀스(mov \$0x0,OFF(%rsp))가 없음 — H(key) 소거 유실?"; return
  fi
  bad_lines="$(unwiped_xmm "$B" store 1 "$nupd")"
  if [ -n "$bad_lines" ]; then
    bad "(a) ${name}::${setup}: update 호출 이전 xmm 스택 저장 중 이후 소거되지 않는 슬롯:"
    echo "$bad_lines" | sed 's/^/        /'
    return
  fi
  # update 이후 스택에서 xmm 으로 읽는 값(= spill 재적재)도 소거된 슬롯이어야 한다.
  bad_lines="$(unwiped_xmm "$B" load "$nupd" 999999)"
  if [ -n "$bad_lines" ]; then
    bad "(a) ${name}::${setup}: update 호출 이후 소거되지 않는 스택 슬롯에서 xmm 적재:"
    echo "$bad_lines" | sed 's/^/        /'
    return
  fi
  good "(a) ${name}::${setup}: update 이전 xmm 스택 저장·이후 적재 모두 소거 범위 안 (스택 소거 저장 ${w} 개)"

  # 반환 경로: `new` 는 Result<Self> 를 by-value 로 돌려준다. Rust 는 NRVO 를 보장하지
  # 않으므로 키 설정된 컨텍스트가 이 프레임에 놓였다가 반환 슬롯으로 복사된다 →
  # 그 스택 사본이 첫 ret 이전에 소거되어야 한다 (패드 $4 byte + 해시 상태).
  if [ "$setup" = "init_in_place" ]; then
    local ninit form nmc st
    ninit="$(first_line "$N" "R_X86_64_[A-Z0-9]+[[:space:]]+.*${hm}(>::|[0-9]+)init_in_place[-+]")"
    if [ "$ninit" -eq 0 ]; then
      bad "(a) ${name}::new 에서 init_in_place 호출을 찾지 못함 — 검사 불가"; return
    fi
    # 복사 추적: init_in_place 에 넘긴 %rdi 의 스택 오프셋 C 가 지역 컨텍스트다.
    # 이후 memcpy 중 원본이 [C, C+2*블록) 인 것(= 키 설정된 컨텍스트 반출)은 1 회,
    # 목적지는 스택이 아니어야 한다 (반환 슬롯). 레지스터→스택 오프셋은
    # `lea OFF(%rsp),%r` / `mov %rsp,%r` / `mov %r,%r` 만 추적한다.
    nmc="$(awk -v lo="$ninit" -v span="$(( $4 * 2 ))" '
      function hexv(s,   n, i, d) { n = 0; for (i = 1; i <= length(s); i++) { d = index("0123456789abcdef", substr(s, i, 1)) - 1; n = n * 16 + d } return n }
      function clobber(   k, a, n) { n = split("rax rcx rdx rsi rdi r8 r9 r10 r11", a, " "); for (k = 1; k <= n; k++) delete off[a[k]] }
      /^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { if (NR > lo) done = 1 }
      done { next }
      # memcpy 주소를 레지스터에 실어 두는 형태: mov 0x0(%rip),%rN + 다음 줄 재배치
      /R_X86_64_[A-Z0-9]+[[:space:]]+memcpy/ { if (pend_call) { is_memcpy = 1 } else if (pend_reg != "") { memreg[pend_reg] = 1 } }
      !/^[[:space:]]+[0-9a-f]+:/ { next }
      {
        # 직전 call 의 처리 (재배치 줄을 본 뒤)
        if (pend_call) {
          if (pend_call_init) { C = ("rdi" in off) ? off["rdi"] : "?" ; seen_init = 1 }
          else if (is_memcpy && seen_init) {
            if (C == "?") { print "NOCTX"; bailed = 1; exit }
            if (("rsi" in off) && off["rsi"] >= C && off["rsi"] < C + span) {
              out++; outline = NR
              if ("rdi" in off) { print "STACKDST"; bailed = 1; exit }
            }
          }
          clobber(); pend_call = 0; is_memcpy = 0; pend_call_init = 0
        }
        pend_reg = ""
        ins = $0; sub(/^[[:space:]]+[0-9a-f]+:[[:space:]]+/, "", ins); sub(/[[:space:]]+#.*/, "", ins)
        if (ins ~ /^call/) {
          pend_call = 1
          if (NR == lo - 1 || NR == lo) pend_call_init = 1
          if (match(ins, /\*%r[a-z0-9]+$/)) { r = substr(ins, RSTART + 2); if (r in memreg) is_memcpy = 1 }
          next
        }
        if (match(ins, /^lea +(-?0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/)) {
          r = ins; sub(/.*,%/, "", r); o = ins; sub(/^lea +/, "", o); sub(/\(%rsp\).*/, "", o)
          off[r] = (o == "") ? 0 : hexv(substr(o, 3)); next
        }
        if (match(ins, /^mov +%rsp,%r[a-z0-9]+$/)) { r = ins; sub(/.*,%/, "", r); off[r] = 0; next }
        if (match(ins, /^mov +%r[a-z0-9]+,%r[a-z0-9]+$/)) {
          a = ins; sub(/^mov +%/, "", a); sub(/,.*/, "", a); r = ins; sub(/.*,%/, "", r)
          if (a in off) off[r] = off[a]; else delete off[r]
          if (a in memreg) memreg[r] = 1; else delete memreg[r]
          next
        }
        if (match(ins, /^mov +0x0\(%rip\),%r[a-z0-9]+$/)) { r = ins; sub(/.*,%/, "", r); pend_reg = r; delete off[r]; delete memreg[r]; next }
        if (match(ins, /,%r[a-z0-9]+$/)) { r = ins; sub(/.*,%/, "", r); delete off[r]; delete memreg[r] }
      }
      END { if (!bailed) { if (!seen_init) print "NOINIT"; else print (out + 0) ":" (outline + 0) } }' "$N")"
    local nout="${nmc#*:}"; nmc="${nmc%%:*}"
    case "$nmc" in
      NOCTX|NOINIT) bad "(a) ${name}::new: init_in_place 에 넘긴 컨텍스트의 스택 위치를 추적하지 못함 (${nmc}) — 검사 불가"; return ;;
      STACKDST) bad "(a) ${name}::new: 키 설정된 컨텍스트가 다른 스택 슬롯으로 memcpy 됨"; return ;;
      0|1) ;;
      *) bad "(a) ${name}::new: 키 설정된 컨텍스트 반출 memcpy ${nmc} 회 (허용 1: 반환 슬롯)"; return ;;
    esac
    if ! check_no_struct_copy "$N" "(a) ${name}::new" xmm-only "$ninit"; then return; fi
    # 소거 창: 반출 memcpy(없으면 init 호출) 이후 ~ 그 뒤 첫 ret.
    local wlo="$ninit"; [ "${nout:-0}" -gt 0 ] && wlo="$nout"
    form="$(byte_wipe_form "$N" "$wlo" "$4")"
    # rustc 가 Drop 을 인라인하지 않고 외곽 호출로 내보낸 경우 (무관한 수정으로도 인라인 결정이
    # 바뀐다 — 2026-12 실측): 반출 이후 첫 ret 이전에 이 타입의 Drop 호출이 있고, 그 Drop 본문이
    # 패드 크기 이상을 휘발성 소거하면 같은 것으로 인정한다. Drop 심볼이 없으면 인정하지 않는다.
    case "$form" in
      none:*)
        if awk -v lo="$wlo" -v t="$hm" '
             NR <= lo { next }
             /^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { exit }
             /R_X86_64_/ && ($0 ~ ("<crypto_module::core::mac::" t " as core::ops::drop::Drop>::drop") || $0 ~ ("core::ptr::drop_(glue|in_place)::<crypto_module::core::mac::" t ">")) { f = 1 }
             END { exit !f }' "$N"; then
          local D="$TMPD/a.$hm.drop" dform
          sym_body "$KC" "mac::${hm} as core::ops::drop::Drop>::drop${SFX}" > "$D"
          [ -s "$D" ] || sym_body "$KC" "drop_(glue|in_place)::<crypto_module::core::mac::${hm}>${SFX}" > "$D"
          if [ -s "$D" ]; then
            dform="$(byte_wipe_form "$D" 1 "$4")"
            case "$dform" in unrolled:*|loop) form="$dform" ;; esac
          fi
        fi ;;
    esac
    case "$form" in
      unrolled:*|loop) ;;
      *) bad "(a) ${name}::new: 컨텍스트 반출 이후 첫 ret 이전에 패드 $4 byte 소거 없음 (${form}) — 키 설정된 컨텍스트의 스택 사본 잔류"; return ;;
    esac
    # 해시 상태 소거: Sha Drop/drop_glue 호출 또는 인라인 워드 소거(8 워드 이상).
    st="$(awk -v lo="$wlo" -v pat="R_X86_64_[A-Z0-9]+[[:space:]]+.*(hash::${hs} as core::ops::drop::Drop>::drop|drop_glue::<crypto_module::core::hash::${hs}>)" '
      NR <= lo { next }
      /^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { exit }
      $0 ~ pat { c = 1 }
      /mov[lq] +\$0x0,(-?0x[0-9a-f]+)?\(%rsp\)/ { w++ }
      END { if (c) print "call"; else if (w >= 8) print "inline"; else print "none" }' "$N")"
    # 컨텍스트 전체의 외곽 drop glue (`drop_glue::<HmacShaNNN>`) 로 소거하는 형태: 그 glue 본문이
    # 해시 타입의 Drop/drop_glue 를 부르거나 패드 + 해시 상태(8 워드) 이상을 0 으로 쓰면 인정.
    if [ "$st" = "none" ]; then
      local G="$TMPD/a.$hm.glue"
      sym_body "$KC" "drop_(glue|in_place)::<crypto_module::core::mac::${hm}>${SFX}" > "$G"
      if [ -s "$G" ] && awk -v lo="$wlo" -v t="$hm" '
           NR <= lo { next }
           /^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { exit }
           /R_X86_64_/ && $0 ~ ("core::ptr::drop_(glue|in_place)::<crypto_module::core::mac::" t ">") { f = 1 }
           END { exit !f }' "$N"; then
        st="$(awk -v pat="R_X86_64_[A-Z0-9]+[[:space:]]+.*(hash::${hs} as core::ops::drop::Drop>::drop|drop_glue::<crypto_module::core::hash::${hs}>)" -v need="$(( $4 + 8 * ${5:-4} ))" '
          $0 ~ pat { c = 1 }
          /movb +\$0x0,/ { b++ }
          END { if (c) print "glue-call"; else if (b >= need) print "glue-inline:" b; else print "none" }' "$G")"
      fi
    fi
    if [ "$st" = "none" ]; then
      bad "(a) ${name}::new: 컨텍스트 반출 이후 첫 ret 이전에 inner 해시 상태 소거 없음"; return
    fi
    good "(a) ${name}::new: 반환 슬롯으로 복사 후 지역 사본 소거 (패드 ${form}, 해시 상태 ${st}, 컨텍스트 반출 memcpy ${nmc} 회)"
  fi
}

# (b)/(h) 공통: finalize_in_place 가 첫 ret 이전에 소거하는지.
check_fip_wipes() { # $1 = asm, $2 = 표시명, $3 = 심볼 정규식(경로::타입), $4 = 최소 movb 개수, $5 = Zeroize 타입 정규식
  local F="$TMPD/fip.body" n
  sym_body "$1" "$3>::finalize_in_place${SFX}" > "$F"
  if [ ! -s "$F" ]; then bad "$2::finalize_in_place 심볼을 찾지 못함 (인라인?)"; return 1; fi
  n="$(byte_wipe_form "$F" 0 "$4")"
  case "$n" in
    unrolled:*|loop) good "$2::finalize_in_place: 첫 ret 이전 $4 byte 휘발성 소거 (${n})"; return 0 ;;
  esac
  if [ -n "$5" ] && awk -v pat="$5" '/^[[:space:]]+[0-9a-f]+:[[:space:]]+ret/ { exit } $0 ~ pat { f=1 } END { exit !f }' "$F"; then
    good "$2::finalize_in_place: 첫 ret 이전 Zeroize::zeroize 호출로 소거"; return 0
  fi
  bad "$2::finalize_in_place: 첫 ret 이전 $4 byte 소거를 찾지 못함 (${n})"; return 1
}

# 본문 검사: 상수 크기 memcpy, xmm 스택→스택 연속 복사.
check_no_struct_copy() { # $1 = 본문, $2 = 표시명, $3 = "xmm-only" 면 memcpy 규칙 생략, $4 = 시작 라인
  local big run lo="${4:-0}"
  big="$(awk -v lo="$lo" '
    function hexv(s,   n, i, d) { n = 0; for (i = 1; i <= length(s); i++) { d = index("0123456789abcdef", substr(s, i, 1)) - 1; n = n * 16 + d } return n }
    { if (match($0, /mov +\$0x[0-9a-f]+,%edx/)) { s = substr($0, RSTART, RLENGTH); sub(/^mov +\$0x/, "", s); sub(/,%edx/, "", s); sz = hexv(s); at = NR } }
    /R_X86_64_[A-Z0-9]+[[:space:]]+memcpy/ { if (NR > lo && at && NR - at <= 6 && sz >= 64) print sz }
  ' "$1" | tr '\n' ' ')"
  if [ "${3:-}" != "xmm-only" ] && [ -n "$big" ]; then bad "$2: 상수 크기 memcpy (byte: ${big}) — 컨텍스트 by-value 이동"; return 1; fi
  run="$(awk -v lo="$lo" '
    NR <= lo { next }
    { if (match($0, /[a-z]+ +(-?0x[0-9a-f]+)?\(%rsp\),%xmm[0-9]+/)) { r = $0; sub(/.*,%/, "", r); ld[r] = 1; next }
      if (match($0, /mov[a-z]+ +%xmm[0-9]+,(-?0x[0-9a-f]+)?\(%rsp\)/)) { r = $0; sub(/.*%xmm/, "xmm", r); sub(/,.*/, "", r)
        if (ld[r]) { cur++; if (cur > best) best = cur } ; ld[r] = 0; next }
      if ($0 ~ /^[[:space:]]+[0-9a-f]+:/) { cur = 0; for (k in ld) ld[k] = 0 } }
    END { print best + 0 }' "$1")"
  if [ "$run" -ge 4 ]; then bad "$2: xmm 스택→스택 연속 복사 ${run} 쌍 — 인라인된 구조체 복사 의심"; return 1; fi
  return 0
}

# 패턴(호출 재배치 줄)에 걸린 호출 **다음 명령부터 `ret` 에 도달 가능한지** — 즉 그 호출이
# 정상 반환 경로 위에 있는지. 주소 순서가 아니라 분기 대상을 따라가는 도달성 검사다
# (에필로그가 함수 앞쪽에 놓이는 배치에서도 성립). unwind 정리 블록은 `_Unwind_Resume`
# 으로 끝나므로, 호출이 거기에만 있으면 ret 에 닿지 못해 실패한다.
# 간접 분기(`jmp *%r`)는 따라가지 않는다. noreturn 호출(패닉류) 뒤로는 진행하지 않는다.
before_ret() {
  awk -v pat="$2" '
    function hexv(s,   n, i, d) { n = 0; for (i = 1; i <= length(s); i++) { d = index("0123456789abcdef", substr(s, i, 1)) - 1; n = n * 16 + d } return n }
    /R_X86_64/ {
      if ($0 ~ pat && !start) start = n
      if ($0 ~ /_Unwind_Resume|panic|slice_index_fail|_fail[-+]|unwrap_failed|expect_failed|handle_alloc_error|abort/) noret[n] = 1
      next
    }
    /^[[:space:]]+[0-9a-f]+:[[:space:]]/ {
      n++; a = $0; sub(/^[[:space:]]+/, "", a); sub(/:.*/, "", a); addr[n] = hexv(a); idx[hexv(a)] = n
      ins = $0; sub(/^[[:space:]]+[0-9a-f]+:[[:space:]]+/, "", ins); text[n] = ins
      next
    }
    END {
      if (!start) exit 1
      qn = 0; q[++qn] = start + 1
      while (qn > 0) {
        c = q[qn--]
        while (c >= 1 && c <= n && !seen[c]) {
          seen[c] = 1; t = text[c]
          if (t ~ /^ret/) exit 0
          if (t ~ /^ud2/) break
          if (t ~ /^call/) { if (noret[c]) break; c++; continue }
          if (t ~ /^j[a-z]+ +[0-9a-f]+ /) {
            tg = t; sub(/^j[a-z]+ +/, "", tg); sub(/ .*/, "", tg); ti = idx[hexv(tg)]
            if (t ~ /^jmp /) { if (!ti) break; c = ti; continue }
            if (ti && !seen[ti]) q[++qn] = ti
            c++; continue
          }
          if (t ~ /^jmp/) break
          c++
        }
      }
      exit 1
    }' "$1"
}

check_caller() { # $1 = 표시명, $2 = 심볼 정규식, $3 = HMAC 타입
  local B="$TMPD/b.body"
  sym_body "$DEF" "$2${SFX}" > "$B"
  if [ ! -s "$B" ]; then bad "(b) $1 심볼을 찾지 못함"; return; fi
  local ninit
  ninit="$(first_line "$B" "R_X86_64_[A-Z0-9]+[[:space:]]+.*$3(>::|[0-9]+)init_in_place[-+]")"
  if [ "$ninit" -eq 0 ]; then
    bad "(b) $1: $3::init_in_place 호출을 찾지 못함 — 검사 불가 (new()? by-value 이동?)"; return
  fi
  check_no_struct_copy "$B" "(b) $1" "" "$ninit" || return
  if grep -qE "R_X86_64_[A-Z0-9]+[[:space:]]+<.*mac::$3>::finalize[-+]" "$B"; then
    bad "(b) $1: by-value $3::finalize 호출 — 원본 컨텍스트가 소거되지 않음"; return
  fi
  if ! before_ret "$B" "R_X86_64_[A-Z0-9]+[[:space:]]+<.*mac::$3>::finalize_in_place[-+]"; then
    bad "(b) $1: ret 에 도달하는 경로 위의 $3::finalize_in_place 호출을 찾지 못함 (정상 경로 소거 미확인)"; return
  fi
  good "(b) $1: 구조체 크기 복사 없음, 정상 경로에서 finalize_in_place 호출"
}

check_oneshot_hash() { # $1 = 함수명, $2 = 해시 타입
  local B="$TMPD/h.body"
  sym_body "$KC" "<crypto_module::core::hash::$1${SFX}" > "$B"
  if [ ! -s "$B" ]; then bad "(h) hash::$1 심볼을 찾지 못함"; return; fi
  if grep -qE "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::$2>::finalize[-+]" "$B"; then
    bad "(h) hash::$1: by-value $2::finalize 호출 — 해시 상태 원본이 소거되지 않음"; return
  fi
  if ! before_ret "$B" "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::$2>::finalize_in_place[-+]"; then
    bad "(h) hash::$1: ret 에 도달하는 경로 위의 $2::finalize_in_place 호출을 찾지 못함"; return
  fi
  good "(h) hash::$1: by-value finalize 없음, 정상 경로에서 finalize_in_place 호출"
}

# (c) ------------------------------------------------------------------------
check_verify() { # $1 = HMAC 타입
  local B="$TMPD/c.body" res
  sym_body "$KC" "mac::$1>::verify${SFX}" > "$B"
  if [ ! -s "$B" ]; then bad "(c) $1::verify 심볼을 찾지 못함 (kcavp 빌드)"; return; fi
  res="$(awk -v pat="R_X86_64_[A-Z0-9]+[[:space:]]+<.*mac::$1>::finalize(_in_place)?[-+]" '
    function hexv(s,   n, i, d) { n = 0; for (i = 1; i <= length(s); i++) { d = index("0123456789abcdef", substr(s, i, 1)) - 1; n = n * 16 + d } return n }
    $0 ~ pat { if (!fin) fin = NR }
    /^[[:space:]]+[0-9a-f]+:[[:space:]]+(cmov[a-z]+|set[a-z]+) / { if (fin) last = NR }
    { line[NR] = $0 }
    END {
      if (!fin) { print "NOFIN"; exit }
      if (!last) { print "NOSEL"; exit }
      n = 0
      for (i = fin; i < last; i++) {
        if (line[i] !~ /^[[:space:]]+[0-9a-f]+:[[:space:]]+j[a-z]+ / || line[i] ~ /[[:space:]]jmp /) continue
        # 허용: 즉시값 상한과 비교한 직후의 **역방향** 분기 = 고정 횟수 소거 루프의 back-edge
        # (`cmp $0x80,%rax; jne <앞쪽>`). 태그 데이터에 의존하지 않는다.
        a = line[i]; sub(/^[[:space:]]+/, "", a); sub(/:.*/, "", a)
        t = line[i]; sub(/^[[:space:]]+[0-9a-f]+:[[:space:]]+j[a-z]+ +/, "", t); sub(/ .*/, "", t)
        if (line[i - 1] ~ /cmp +\$0x[0-9a-f]+,%r/ && hexv(t) < hexv(a)) { loops++; continue }
        n++
      }
      print n ":" (loops + 0)
    }' "$B")"
  case "$res" in
    NOFIN) bad "(c) $1::verify: finalize 호출 앵커를 찾지 못함 (인라인?)" ;;
    NOSEL) bad "(c) $1::verify: finalize 이후 cmov/setcc 를 찾지 못함 — 비교가 분기로 컴파일?" ;;
    0:*)   good "(c) $1::verify: finalize 호출 ~ 최종 cmov/setcc 사이 데이터 의존 조건 분기 0 개 (고정 횟수 소거 루프 back-edge ${res#*:} 개 제외)" ;;
    *)     bad "(c) $1::verify: finalize 호출 ~ 최종 cmov/setcc 사이 조건 분기 ${res%%:*} 개 — ct_eq 조기 종료 의심" ;;
  esac
}

echo "== (a) 키 설정 spill =="
check_key_setup "HmacSha256" "HmacSha256" "Sha256" 64
check_key_setup "HmacSha512" "HmacSha512" "Sha512" 128

echo "== (b) 컨텍스트 by-value 이동 =="
check_caller "mac::hmac_sha256" "<crypto_module::core::mac::hmac_sha256" "HmacSha256"
check_caller "mac::hmac_sha512" "<crypto_module::core::mac::hmac_sha512" "HmacSha512"
check_caller "kbkdf::kbkdf_counter_hmac_sha256" "<crypto_module::core::kbkdf::kbkdf_counter_hmac_sha256" "HmacSha256"
check_fip_wipes "$KC" "(b) HmacSha256" "mac::HmacSha256" 64 ""
check_fip_wipes "$KC" "(b) HmacSha512" "mac::HmacSha512" 128 ""

echo "== (h) 일회성 해시 =="
check_oneshot_hash sha256 Sha256
check_oneshot_hash sha224 Sha224
check_oneshot_hash sha512 Sha512
check_oneshot_hash sha384 Sha384
check_fip_wipes "$KC" "(h) Sha256" "hash::Sha256" 64  "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::Sha256 as zeroize::Zeroize>::zeroize"
check_fip_wipes "$KC" "(h) Sha224" "hash::Sha224" 64  "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::Sha224 as zeroize::Zeroize>::zeroize"
check_fip_wipes "$KC" "(h) Sha512" "hash::Sha512" 128 "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::Sha512 as zeroize::Zeroize>::zeroize"
check_fip_wipes "$KC" "(h) Sha384" "hash::Sha384" 128 "R_X86_64_[A-Z0-9]+[[:space:]]+<.*hash::Sha384 as zeroize::Zeroize>::zeroize"

echo "== (c) verify 상수시간 =="
check_verify HmacSha256
check_verify HmacSha512

if [ "$fail" -eq 0 ]; then
  echo "[OK] HMAC/KBKDF/SHA-2 스택 잔류물 검사 통과 (검사하지 않는 범위는 헤더 참조)."
  exit 0
fi
echo
echo "조치: mac.rs (init_in_place 의 black_box 패드 참조, finalize_in_place 소거),"
echo "kbkdf.rs (prf.finalize_in_place), hash.rs (finalize_in_place 의 self.zeroize) 를 확인하라."
exit 1
