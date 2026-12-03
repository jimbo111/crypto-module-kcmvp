#!/usr/bin/env bash
# LEA / HIGHT 잔류 비밀·상수시간 회귀 검사 — **컴파일된 기계어** 수준.
#
# 배경: 스택 잔류물(반환 후 죽은 스택에 남는 라운드키 사본)과 컴파일러가 되살린
# 비밀 의존 분기는 소스 리뷰나 단위 테스트로는 보이지 않는다. safe Rust 로는 죽은
# 스택을 읽을 수 없으므로, scripts/check_ct_scalar_mul.sh 와 같은 방식으로 release
# 산출물을 disassemble 해서 확인한다.
#
# 검사 항목:
#   (LH-1) LeaKey128/192/256::new — 라운드키 테이블을 반환 슬롯으로 memcpy 한 뒤
#          스택 scratch 를 0 으로 덮는 store 가 있어야 한다.
#   (LH-2) HightKey128::new — 서브키 테이블(SK = K + 공개 δ → 마스터키와 동치)을
#          반환 슬롯으로 복사한 **뒤에** 스택 scratch 0-store 가 있어야 한다.
#   (LH-3) HIGHT CBC PKCS#7 unpad — 유효성 판정은 black_box spill 에 대한 **단일**
#          분기여야 한다. pad 길이 바이트(비밀)의 범위에 대한 별도 분기 금지.
#   (LH-4) HIGHT ECB / CBC-nopad 암호화 — 블록 함수에 참조로 넘기는 스택 블록
#          (평문, 평문⊕prev)을 마지막 호출 뒤에 0 으로 덮어야 한다.
#
# 사용: ./scripts/check_lea_hight_wipe.sh
# 종료코드 0 = 클린, 1 = 회귀 감지. 툴체인(rustc --version)이 바뀌면 반드시 재실행.

set -uo pipefail
cd "$(dirname "$0")/.."

# x86-64 AT&T disassembly 전용 매처다. 다른 아키텍처에서는 심볼은 찾아도 패턴이 하나도 맞지 않아
# 검사가 공허하게 통과하거나 엉뚱하게 실패한다 — 검증할 수 없는 호스트에서는 거부한다
# (check_ct_scalar_mul.sh / check_kex_residue.sh 와 같은 규칙. aarch64 는 check_aarch64.sh).
HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
case "$HOST" in
  x86_64-*) ;;
  *) echo "FAIL: 호스트 '${HOST}' 는 본 가드가 검증할 수 없는 아키텍처 (x86_64 전용 매처)."
     exit 1 ;;
esac

echo "[*] $(rustc --version 2>/dev/null || echo 'rustc 버전 확인 불가')"
echo "[*] release 빌드 (opt-level=3) ..."
cargo build --release --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }

LIB="${CARGO_TARGET_DIR:-target}/release/libcrypto_module.rlib"
[ -f "$LIB" ] || { echo "산출물 없음: $LIB"; exit 1; }

ALL="$(mktemp)"; BODY="$(mktemp)"
trap 'rm -f "$ALL" "$BODY"' EXIT

# demangle(-C) + 재배치(-r) 포함 덤프. rlib 는 미링크 오브젝트라 memcpy/call 대상이
# 재배치 라인(R_X86_64_*)으로만 드러난다.
objdump -dr -C --no-show-raw-insn "$LIB" 2>/dev/null > "$ALL"
[ -s "$ALL" ] || { echo "FAIL: objdump 출력 없음 (objdump 부재?)"; exit 1; }

# 심볼 본문 추출: $1 = 심볼 헤더 라인에 대한 awk 정규식. 결과는 $BODY.
sym_body() { awk -v pat="$1" '/^[0-9a-f]+ <.*>:$/{f=($0 ~ pat)} f{print}' "$ALL" > "$BODY"; [ -s "$BODY" ]; }

fail=0
bad()  { echo "FAIL: $*"; fail=1; }
good() { echo "[OK] $*"; }

# 마지막 marker 라인 **이후** 에 나오는 "스택 scratch 로의 0-store" 개수를 센다.
# 인정하는 형태 (LLVM 은 zeroize 의 volatile 루프를 세 가지로 낸다):
#   - %rsp 색인:      movl $0x0,-0x4(%rsp,%rax,1)
#   - %rsp 고정 변위: movb $0x0,-0x70(%rsp)
#   - 포인터 레지스터: lea 0x10(%rsp),%rax ... movl $0x0,(%rax)
# marker 가 없으면 "NOMARK".
zero_stores_after() { # $1 = marker 정규식
  awk -v marker="$1" '
    { L[NR] = $0; if ($0 ~ marker) last = NR }
    END {
      if (!last) { print "NOMARK"; exit }
      for (i = 1; i <= NR; i++)
        if (L[i] ~ /lea +-?(0x[0-9a-f]+)?\(%rsp[^)]*\),%r[a-z0-9]+$/) {
          r = L[i]; sub(/.*,%/, "", r); ptr[r] = 1
        }
      n = 0
      for (i = last + 1; i <= NR; i++) {
        if (L[i] !~ /mov[blwq]? +\$0x0,/) continue
        if (L[i] ~ /\(%rsp/) { n++; continue }
        for (r in ptr) if (index(L[i], "(%" r)) { n++; break }
      }
      print n
    }' "$BODY"
}

# 래퍼가 본체를 **호출** 하고 (인라인 사본 없음) memcpy 로 테이블을 옮기지 않는지.
check_wrapper_calls() { # $1 = 표시명, $2 = 래퍼 심볼 정규식, $3 = 호출 대상 재배치 정규식
  if ! sym_body "$2"; then bad "$1 심볼을 찾지 못함 — 검사 불가"; return; fi
  if ! grep -qE "R_X86_64_(PLT32|PC32|GOTPCREL(X)?)[[:space:]]+$3" "$BODY"; then
    bad "$1 가 키 스케줄 본체를 호출하지 않음 — 인라인 사본이 가드를 벗어남"; return
  fi
  if grep -qE 'R_X86_64_[A-Z0-9_]+[[:space:]]+memcpy' "$BODY"; then
    bad "$1 에 memcpy — 라운드키 테이블의 미소거 스택 사본 의심"; return
  fi
  good "$1 → 본체 호출, 테이블 memcpy 없음"
}

# ---------------------------------------------------------------------------
# (LH-1) LEA 키 스케줄 scratch 소거
# ---------------------------------------------------------------------------
for n in 128 192 256; do
  name="LeaKey${n}::new"
  if ! sym_body "<<crypto_module::core::lea::LeaKey${n}>::new>:\$"; then
    bad "${name} 심볼을 찾지 못함 — 검사 불가 (심볼명 변경/인라인?)"; continue
  fi
  z="$(zero_stores_after 'R_X86_64_[A-Z0-9_]+[[:space:]]+memcpy')"
  if [ "$z" = "NOMARK" ]; then
    bad "${name} 에 반환 슬롯 memcpy 가 없음 — 코드 모양이 바뀜, 가드 갱신 필요"
  elif [ "$z" -eq 0 ]; then
    bad "${name}: 반환 슬롯 memcpy 이후 스택 scratch 소거 없음 — 라운드키 잔류"
  else
    good "${name}: memcpy 이후 scratch 0-store ${z} 개"
  fi
  check_wrapper_calls "<LeaKey${n} as DrbgBlockCipher>::new" \
    "<<crypto_module::core::lea::LeaKey${n} as .*DrbgBlockCipher>::new>:\$" \
    "<crypto_module::core::lea::LeaKey${n}>::new"
done

# ---------------------------------------------------------------------------
# (LH-2) HIGHT 키 스케줄 scratch 소거
#   scratch 는 red zone(음수 변위, -0x70(%rsp)..)에 놓인다. 0-store 가 "어딘가에"
#   있는 것으로는 부족하다 — 반환 슬롯으로의 **마지막** 복사(%rsp 가 아닌 레지스터
#   기준 movups %xmmN,NN(%reg), 또는 memcpy) 이후여야 한다.
# ---------------------------------------------------------------------------
name="HightKey128::new"
if ! sym_body '<<crypto_module::core::hight::HightKey128>::new>:$'; then
  bad "${name} 심볼을 찾지 못함 — 검사 불가 (심볼명 변경/인라인?)"
else
  z="$(zero_stores_after '(movups +%xmm[0-9]+,(0x[0-9a-f]+)?\(%r(ax|bx|cx|dx|di|si|[0-9]+)\)$|R_X86_64_[A-Z0-9_]+[[:space:]]+memcpy)')"
  if [ "$z" = "NOMARK" ]; then
    bad "${name} 에 반환 슬롯 복사가 없음 — 코드 모양이 바뀜, 가드 갱신 필요"
  elif [ "$z" -eq 0 ]; then
    bad "${name}: 반환 슬롯 복사 이후 스택 scratch 소거 없음 — 서브키(=마스터키) 잔류"
  else
    good "${name}: 반환 슬롯 복사 이후 scratch 0-store ${z} 개"
  fi
fi
check_wrapper_calls "<HightKey128 as DrbgBlockCipher>::new" \
  '<<crypto_module::core::hight::HightKey128 as .*DrbgBlockCipher>::new>:$' \
  '<crypto_module::core::hight::HightKey128>::new'

# ---------------------------------------------------------------------------
# (LH-3) HIGHT PKCS#7 unpad 단일 분기
#   black_box(diff) 는 스택 spill 후 `cmpb $0x0,NN(%rsp)` 로 다시 읽힌다. 그 cmpb 가
#   존재해야 하고, (a) spill store 와 cmpb 사이에 조건 분기가 없어야 하며,
#   (b) 마스크 코드 ~ cmpb 구간에 pad 길이 바이트에 대한 범위 비교
#   (`cmp $0x7|$0x8,%8bit-reg` + ja/jbe/jae/jb) 가 없어야 한다.
#   unpad 는 보통 메서드에 인라인되지만, 안 될 경우를 대비해 두 심볼을 모두 본다.
# ---------------------------------------------------------------------------
unpad_found=0
for pat in '<<crypto_module::core::hight::HightKey128>::cbc_decrypt>:$' \
           '<crypto_module::core::hight::hight_cbc_decrypt_pkcs7>:$'; do
  sym_body "$pat" || continue
  grep -qE 'cmpb +\$0x0,(0x[0-9a-f]+)?\(%rsp\)' "$BODY" || continue
  unpad_found=1
  r="$(awk '
    { L[NR] = $0 }
    /cmpb +\$0x0,(0x[0-9a-f]+)?\(%rsp\)/ { cmpl = NR }
    END {
      slot = L[cmpl]; sub(/.*\$0x0,/, "", slot)            # NN(%rsp)
      for (i = cmpl - 1; i >= 1; i--) {
        op = L[i]
        if (index(op, "," slot) && op ~ /mov +%[a-z0-9]+,/) { sp = i; break }
      }
      if (!sp) { print "NOSPILL"; exit }
      for (i = sp + 1; i < cmpl; i++)
        if (L[i] ~ /[[:space:]]j[a-z]+ / && L[i] !~ /[[:space:]]jmp /) { print "BRANCH " L[i]; exit }
      lo = cmpl - 60; if (lo < 1) lo = 1
      for (i = lo; i < cmpl; i++)
        if (L[i] ~ /cmp +\$0x[78],%([a-ds]|[sd]i|bp|sp)l$/ || L[i] ~ /cmp +\$0x[78],%r[0-9]+b$/)
          for (k = i + 1; k <= i + 3 && k <= NR; k++)
            if (L[k] ~ /[[:space:]]j(a|be|ae|b) /) { print "RANGE " L[i]; exit }
      print "OK"
    }' "$BODY")"
  case "$r" in
    OK)      good "HIGHT PKCS#7 unpad: black_box spill 에 대한 단일 분기" ;;
    NOSPILL) bad "HIGHT PKCS#7 unpad: black_box spill store 를 찾지 못함 — 가드 갱신 필요" ;;
    *)       bad "HIGHT PKCS#7 unpad: pad 길이(비밀) 범위에 대한 별도 분기 — ${r}" ;;
  esac
  break
done
[ "$unpad_found" -eq 1 ] || bad "HIGHT PKCS#7 unpad 의 black_box spill 비교(cmpb \$0x0,NN(%rsp))를 찾지 못함 — 배리어 유실 또는 심볼 변경"

# ---------------------------------------------------------------------------
# (LH-4) HIGHT ECB / CBC-nopad 암호화의 입력 블록 슬롯 소거
#   "0-store 가 있다" 로는 부족하다 (Vec 초기화의 movq $0x0,0x10(%rsp) 등이 우연히
#   통과시킨다). encrypt_block 호출의 &block 인자(%rsi)에서 슬롯 변위 NN 을 뽑고,
#   **마지막 호출 이후** 에 바로 그 NN(%rsp) 를 덮는 바이트 0-store (고정 변위·색인,
#   또는 lea NN(%rsp),%reg 로 잡은 포인터 경유) 를 요구한다.
# ---------------------------------------------------------------------------
check_block_slot_wipe() { # $1 = 표시명, $2 = 심볼 정규식
  if ! sym_body "$2"; then bad "$1 심볼을 찾지 못함 — 검사 불가"; return; fi
  local r
  r="$(awk '
    { L[NR] = $0 }
    /R_X86_64_[A-Z0-9_]+[[:space:]]+<crypto_module::core::hight::HightKey128>::encrypt_block/ {
      # 재배치 라인 직전이 call, 그 앞 몇 줄 안에서 두 번째 인자(%rsi = &block)를 찾는다:
      #   lea NN(%rsp),%rsi  |  mov %rsp,%rsi  |  mov %REG,%rsi (REG = 앞선 lea NN(%rsp),%REG)
      for (i = NR - 1; i >= NR - 6 && i >= 1; i--) {
        if (L[i] ~ /lea +-?(0x[0-9a-f]+)?\(%rsp\),%rsi$/) {
          slot = L[i]; sub(/.*lea +/, "", slot); sub(/,%rsi$/, "", slot); last = NR; break
        }
        if (L[i] ~ /mov +%rsp,%rsi$/) { slot = "(%rsp)"; last = NR; break }
        if (L[i] ~ /mov +%r[a-z0-9]+,%rsi$/) {
          reg = L[i]; sub(/.*mov +%/, "", reg); sub(/,%rsi$/, "", reg)
          for (j = i - 1; j >= 1; j--)
            if (L[j] ~ /lea +-?(0x[0-9a-f]+)?\(%rsp\),%r[a-z0-9]+$/ && index(L[j], ",%" reg)) {
              slot = L[j]; sub(/.*lea +/, "", slot); sub(/,%r[a-z0-9]+$/, "", slot); last = NR; break
            }
          if (last == NR) break
        }
      }
    }
    END {
      if (!last) { print "NOCALL"; exit }
      base = slot; sub(/\)$/, "", base)                      # "NN(%rsp"
      for (i = 1; i <= NR; i++)
        if (index(L[i], "lea") && index(L[i], slot ",%r")) { r = L[i]; sub(/.*,%/, "", r); if (r != "rsi") ptr[r] = 1 }
      n = 0
      for (i = last + 1; i <= NR; i++) {
        # zeroize 는 [u8; 8] 을 바이트 단위 volatile store 로 지운다 → movb 만 센다.
        # (hoist 된 `let mut blk = [0u8; 8]` 의 초기화는 movq 한 번이고, 빈 입력 경로에
        #  놓이면 주소상 마지막 호출 "뒤" 에 올 수 있다 — 그것을 소거로 오인하지 않는다.)
        if (L[i] !~ /movb +\$0x0,/) continue
        if (index(L[i], "," base ")") || index(L[i], "," base ",")) { n++; continue }
        for (r in ptr) if (index(L[i], ",(%" r)) { n++; break }
      }
      print n " " slot
    }' "$BODY")"
  case "$r" in
    NOCALL) bad "$1: encrypt_block 호출의 스택 블록 인자를 찾지 못함 — 코드 모양이 바뀜, 가드 갱신 필요" ;;
    "0 "*)  bad "$1: 블록 슬롯 ${r#* } 이 마지막 encrypt_block 호출 뒤에 소거되지 않음 — 평문 블록 잔류" ;;
    *)      good "$1: 블록 슬롯 ${r#* } 0-store ${r%% *} 개 (마지막 호출 이후)" ;;
  esac
}
check_block_slot_wipe "HightKey128::ecb_encrypt" \
  '<<crypto_module::core::hight::HightKey128>::ecb_encrypt>:$'
check_block_slot_wipe "HightKey128::cbc_encrypt_nopad" \
  '<<crypto_module::core::hight::HightKey128>::cbc_encrypt_nopad>:$'

if [ "$fail" -eq 0 ]; then
  echo "[OK] LEA/HIGHT 잔류 비밀 가드 통과."
  exit 0
fi
echo
echo "조치: src/core/lea.rs / src/core/hight.rs 의 zeroize::Zeroizing scratch,"
echo "#[inline(never)], black_box 배리어가 제거되었는지 확인하라."
exit 1
