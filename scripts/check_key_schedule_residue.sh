#!/usr/bin/env bash
# 키 스케줄 스택 잔류물 회귀 검사 (ARIA / SEED) — **컴파일된 기계어** 수준.
#
# 대상 생성자 7 개: `AriaKey{128,192,256}::new`, `SeedKey128::new`, 그리고 ARIA 등가
# 복호 라운드키 `AriaDecKeys<{13,15,17}>::new` (ECB/CBC 복호가 모드 호출당 1 회 생성).
#
# 배경: `AriaKey{128,192,256}::new` / `SeedKey128::new` 가 스케줄을 지역 배열에 만든 뒤
# 구조체로 옮겨(move) 반환하면, 반환 슬롯으로 복사된 뒤의 **원본 지역 배열이 소거되지
# 않은 채 스택에 남는다**. Rust 의 move 는 원본을 drop 하지 않으므로 `ZeroizeOnDrop`
# 이 걸리지 않는다. 소스만 봐서는 보이지 않고 disassembly 로만 드러난다.
#
# 현재 구조 (src/core/aria.rs `impl_aria_key!`, src/core/seed.rs):
#   - `new` 는 `#[inline(never)]`. 자기 프레임의 `staged` 에 스케줄을 만들고 반환
#     슬롯으로 **복사**한 뒤 `staged` 를 소거한다.
#   - 호출자는 자신의 저장 위치를 반환 슬롯(sret)으로 넘긴다 → 추가 사본 없음.
#
# 본 스크립트가 검사하는 것:
#   (1) 일곱 `::new` 가 독립 심볼로 존재 (인라인되면 호출자 쪽에서 반환값이 임시 슬롯을
#       거쳐 다시 memcpy 되고 원본이 남는다 — 실제로 관측된 회귀).
#   (2) `::new` 본문: 스케줄 크기 memcpy 가 최대 1 회, 그리고 마지막 복사 **뒤에**
#       staged 소거(zeroize/drop 호출 또는 인라인 0 저장)가 있다. 0 저장 개수 기준은
#       휴리스틱이다 (루프 형태면 한 바퀴분만 보인다).
#   (3) `::new` 를 호출하는 Engine 메서드(`CryptoEngine::*`), DRBG 어댑터
#       (`<Key as DrbgBlockCipher>::new`), ARIA 복호 모드 메서드
#       (`AriaKeyN::{ecb_decrypt,cbc_decrypt,cbc_decrypt_nopad}`): 호출 직후 스케줄
#       크기 복사가 없다.
#   (4) 그 밖의 호출자(DRBG core/df, self_test 등)는 **WARN** 으로만 보고한다 —
#       `B::new(..).expect(..)` 처럼 Result 에서 키를 꺼내 옮기는 호출부는
#       src/core/aria.rs·seed.rs 밖에서 고쳐야 한다.
#
# 검사하지 **않는** 것 (한계): 스케줄 계산 중의 레지스터 spill, debug 빌드,
# kcavp 러너의 `Box::new(Key::new(..))`, x86-64 외 아키텍처의 명령어 패턴.
#
# 심볼을 못 찾으면 FAIL (검사 없이 OK 를 내지 않는다). 툴체인(`rustc --version`)이나
# 최적화 옵션이 바뀌면 반드시 재실행.
#
# 사용: ./scripts/check_key_schedule_residue.sh
# 종료코드 0 = 클린, 1 = 회귀 감지 또는 검사 불가.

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

echo "[*] release 빌드 (opt-level=3) ..."
cargo build --release --lib --quiet 2>/dev/null || { echo "빌드 실패"; exit 1; }

LIB="${CARGO_TARGET_DIR:-target}/release/libcrypto_module.rlib"
[ -f "$LIB" ] || { echo "산출물 없음: $LIB"; exit 1; }

ALL="$(mktemp)"
trap 'rm -f "$ALL"' EXIT

# demangle(-C) + 재배치(-r): rlib 는 링크 전이라 call 대상이 재배치 줄에만 나온다.
objdump -d -r -C --no-show-raw-insn "$LIB" 2>/dev/null > "$ALL"
[ -s "$ALL" ] || { echo "FAIL: objdump 출력 없음 (objdump 부재?)"; exit 1; }

awk '
function keysize(k) {            # 스케줄 바이트 수 (memcpy 길이 즉치값)
  if (k == "AriaKey128" || k == "AriaDecKeys<13>") return "d0"
  if (k == "AriaKey192" || k == "AriaDecKeys<15>") return "f0"
  if (k == "AriaKey256" || k == "AriaDecKeys<17>") return "110"
  return "80"                     # SeedKey128: 32 × u32
}
function is_vec_load(l)  { return l ~ /[ \t](movaps|movups|movdqa|movdqu)[ \t]+-?(0x[0-9a-f]+)?\(%rsp\),%xmm/ }
function is_vec_store(l) { return l ~ /[ \t](movaps|movups|movdqa|movdqu)[ \t]+%xmm[0-9]+,-?(0x[0-9a-f]+)?\(%r/ && l !~ /\(%rsp\)$/ }
function is_vec_store_any(l) { return l ~ /[ \t](movaps|movups|movdqa|movdqu)[ \t]+%xmm[0-9]+,-?(0x[0-9a-f]+)?\(%r/ }
function is_new_reloc(l) { return l ~ /R_X86_64_[A-Z0-9_]+[ \t]+<crypto_module::core::(aria|seed)::((Aria|Seed)Key[0-9]+|AriaDecKeys<[0-9]+>)>::new-0x4/ }

# ---- (1)(2) `::new` 본문 검사
function check_new(k,    i, sz, n_cpy, last_cpy, wipe_call, zero_st, vs, need) {
  sz = keysize(k); n_cpy = 0; last_cpy = 0; vs = 0
  for (i = 1; i <= n; i++) {
    if (body[i] ~ /R_X86_64_[A-Z0-9_]+[ \t]+memcpy/ && seen_len[sz]) { n_cpy++; last_cpy = i }
    if (body[i] ~ ("mov[ \t]+\\$0x" sz ",%edx")) seen_len[sz] = 1
    if (is_vec_store(body[i])) { vs++; last_vs = i }
  }
  delete seen_len
  if (n_cpy == 0 && vs >= 4) { n_cpy = 1; last_cpy = last_vs }   # 인라인 벡터 복사 (SEED)
  if (n_cpy > 1) { printf "FAIL: %s::new 에 스케줄 크기(0x%s) memcpy %d 회 — 중간 사본 발생\n", k, sz, n_cpy; fail = 1; return }
  wipe_call = 0; zero_st = 0
  for (i = last_cpy + 1; i <= n; i++) {
    if (body[i] ~ ("R_X86_64_[A-Z0-9_]+[ \t]+<crypto_module::core::(aria|seed)::" k " as (zeroize::Zeroize>::zeroize|core::ops::drop::Drop>::drop)")) wipe_call = 1
    # rustc 가 Drop 을 외곽 함수로 뽑으면 (`core::ptr::drop_glue::<T>` / `drop_in_place::<T>`) 위 이름이
    # 안 보인다 — 무관한 파일 수정만으로도 인라인 결정이 바뀌어 이 형태가 나온다 (2026-12 실측).
    if (body[i] ~ ("R_X86_64_[A-Z0-9_]+[ \t]+core::ptr::(drop_glue|drop_in_place)::<crypto_module::core::(aria|seed)::" k ">")) wipe_call = 1
    if (body[i] ~ /[ \t]mov[bwlq][ \t]+\$0x0,-?(0x[0-9a-f]+)?\(%rsp[,)]/) zero_st++
  }
  need = (k == "SeedKey128") ? 32 : 16      # SEED: u32 32 개 / ARIA: 16 바이트 단위 펼친 루프
  if (n_cpy == 1 && !wipe_call && zero_st < need) {
    printf "FAIL: %s::new — 반환 슬롯 복사 뒤 staged 소거가 보이지 않음 (zeroize/drop 호출 없음, 0 저장 %d 개)\n", k, zero_st; fail = 1; return
  }
  printf "[OK] %s::new — 스케줄 복사 %d 회, 복사 뒤 소거 %s\n", k, n_cpy, (wipe_call ? "zeroize/drop 호출" : "인라인 0 저장 " zero_st " 개")
  ok_new[k] = 1
}

# ---- (3)(4) 호출자 검사: `::new` 호출 직후 창(다음 new 호출 전, 최대 24 명령)
function check_callers(    i, j, k, sz, w, has_cpy, has_len, vl, vs2, strict, tag) {
  strict = (sym ~ /^<crypto_module::CryptoEngine>::/ || sym ~ /DrbgBlockCipher>::new$/ || sym ~ /^<crypto_module::core::aria::AriaKey[0-9]+>::(ecb_decrypt|cbc_decrypt|cbc_decrypt_nopad)$/)
  for (i = 1; i <= n; i++) {
    if (!is_new_reloc(body[i])) continue
    k = body[i]; sub(/.*::(aria|seed)::/, "", k); sub(/>::new.*/, "", k)
    sz = keysize(k); has_cpy = 0; has_len = 0; vl = 0; vs2 = 0; w = 0
    for (j = i + 1; j <= n && w < 24; j++) {
      if (is_new_reloc(body[j])) break
      if (body[j] ~ /R_X86_64_/) { if (body[j] ~ /[ \t]memcpy/) has_cpy = 1; continue }
      w++
      if (body[j] ~ ("mov[ \t]+\\$0x" sz ",%edx")) has_len = 1
      if (is_vec_load(body[j])) vl++
      if (is_vec_store_any(body[j])) vs2++   # 스택→스택 복사도 포함 (0 초기화는 load 가 없어 제외됨)
    }
    if (strict) n_strict++; else n_other++
    if ((has_cpy && has_len) || (vl >= 6 && vs2 >= 6)) {
      if (strict) { printf "FAIL: %s — %s::new 호출 직후 스케줄 크기(0x%s) 복사\n", sym, k, sz; fail = 1 }
      else if (!(sym in warned)) { printf "WARN: %s — %s::new 반환값을 다시 복사 (호출부에서 수정 필요)\n", sym, k; warned[sym] = 1; n_warn++ }
    }
  }
}

function flush_sym(    k) {
  if (sym == "") return
  if (sym ~ /^<crypto_module::core::(aria|seed)::((Aria|Seed)Key[0-9]+|AriaDecKeys<[0-9]+>)>::new$/) {
    k = sym; sub(/^<crypto_module::core::(aria|seed)::/, "", k); sub(/>::new$/, "", k)
    check_new(k)
  }
  if (has_new_reloc) check_callers()
}

/^[0-9a-f]+ <.*>:$/ {
  flush_sym()
  sym = $0; sub(/^[0-9a-f]+ </, "", sym); sub(/>:$/, "", sym)
  n = 0; has_new_reloc = 0; delete body
  next
}
sym != "" { body[++n] = $0; if (is_new_reloc($0)) has_new_reloc = 1 }

END {
  flush_sym()
  nk = split("AriaKey128 AriaKey192 AriaKey256 SeedKey128 AriaDecKeys<13> AriaDecKeys<15> AriaDecKeys<17>", keys, " ")
  for (i = 1; i <= nk; i++) if (!(keys[i] in ok_new)) {
    printf "FAIL: %s::new 검사 통과 기록 없음 — 심볼 없음(인라인/이름 변경?) 또는 위 FAIL\n", keys[i]; fail = 1
  }
  if (n_strict + 0 < 30) { printf "FAIL: Engine/DRBG 어댑터/복호 모드의 ::new 호출 지점 %d 개만 발견 (기대 ≥ 30) — 검사 사각지대\n", n_strict + 0; fail = 1 }
  else printf "[OK] Engine/DRBG 어댑터/복호 모드 호출 지점 %d 개 — 호출 직후 스케줄 복사 없음 (FAIL 줄이 없을 때)\n", n_strict
  printf "[i] 그 밖의 호출 지점 %d 개 중 WARN 심볼 %d 개\n", n_other + 0, n_warn + 0
  exit fail ? 1 : 0
}
' "$ALL"
rc=$?

if [ "$rc" -eq 0 ]; then
  echo "[OK] ARIA/SEED 키 스케줄 — 반환 뒤 미소거 사본 패턴 없음 (검사 범위는 스크립트 머리말 참조)."
  exit 0
fi
echo
echo "조치: src/core/aria.rs (impl_aria_key!) / src/core/seed.rs 의 \`new\` 가 #[inline(never)] 이고"
echo "\`staged\` 를 move 가 아니라 복사(\`Self { rk: staged.rk }\`) 로 내보내는지 확인하라 (AriaDecKeys::new 도 동일)."
exit 1
