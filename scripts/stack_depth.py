#!/usr/bin/env python3
# 정적 최악 스택 깊이 계산기 — release rlib 의 disassembly 로 호출 그래프를 만들고
# "죽은 스택 소거" 길이가 소거 대상 경로의 가장 깊은 호출 사슬을 덮는지 확인한다.
# (scripts/check_kex_residue.sh 가 부른다. Python 3 표준 라이브러리 + binutils 만 쓴다.)
#
# 모델 (x86_64 SysV, AT&T 문법 objdump 출력)
#   frame(f) = 8·(f 안의 push 개수) + Σ(`sub $N,%rsp` 류) + probe 루프 크기 + 정렬 여유
#              — 경로와 무관하게 함수 전체를 더하므로 실제 이상 (상한).
#   depth(f) = max( frame(f) + 128 (red zone),
#                   frame(f) + max_호출(8 + depth(callee)),  max_꼬리호출(depth(callee)) )
#              8 = 반환 주소. 꼬리 호출(다른 함수로 `jmp`)은 프레임을 푼 뒤이므로 더하지 않는다.
#   한 진입점이 호출자 rsp 아래로 쓰는 바이트 = 8 + depth(진입점).
#   소거 함수가 덮는 범위 = 호출자 rsp 아래 [gap, cover) — 소거 함수의 push/sub/lea/memset 길이에서
#   읽는다. gap 은 소거 함수 자신의 반환 주소·push 가 덮어쓰는 자리여야 한다 (틈이 있으면 FAIL).
#   요구: cover ≥ 8 + depth(진입점) + 여유(--min-margin).
#   경로 안에서 불리는 소거 함수(자기 자신, --zero-writer)는 프레임에 0 만 남기므로 push 만 센다.
#   (--raw 는 이것을 끄고 프레임 전체를 센다 — 스택을 칠해 잰 실행 측정값과 직접 견줄 때 쓴다.)
#
# 2026-12 실측 대조 (rustc 1.97.0, ml-kem 0.3.0, x86_64): 공개 API 세 연산의 정적 깊이는
#   스택 최고 수위 실측값 + 256~264 byte (= libc 허용치 + 반환 주소) 로 일치했다.
#
# 풀지 못하면 0 으로 치지 않고 FAIL 한다: 정의를 못 찾은 심볼, 레지스터/메모리 간접 호출
# (GOT 재배치로 심볼이 정해지는 것은 푼다), 재귀, 동적 스택 할당, 모르는 rsp 조작.
#
# 레지스터 간접 호출 (`call *%r13`, `jmp *%rax`): 컴파일러는 자주 쓰는 GOT 항목 (memcpy,
#   __rust_dealloc, drop_slow …) 을 레지스터에 올려 두고 부른다. `got_dataflow` 가 함수 안의
#   전진 데이터 흐름으로 "이 지점에서 이 레지스터 = 어느 GOT 심볼" 을 구한다 (합류 = 교집합의
#   합집합, 모르면 FAIL). 2026-12 7차에서 두 군데의 정밀도를 고쳤다 — 둘 다 "모름" 쪽으로만
#   틀리던 것 (FAIL 을 냈지 깊이를 줄이지는 않았다):
#     - GOT 를 거친 꼬리 호출 (`jmp *sym@GOTPCREL(%rip)`, 레지스터가 GOT 심볼인 `jmp *%reg`)
#       을 점프 테이블로 보고 상태를 함수의 모든 명령에 퍼뜨리던 것 → 꼬리 호출은 후속 없음.
#     - 무조건 jmp 뒤에 놓인 (정적 선행자가 있는) 루프 블록을 landing pad 로 보고 빈 상태로
#       씨를 뿌리던 것 → 선행자가 없는 명령만 landing pad.
#   vtable 호출처럼 데이터 흐름으로 풀 수 없는 것은 여전히 INDIRECT 표에 손으로 적어야 한다.
#
# 가정 — 아래 표에 명시하고, 실제로 쓰인 항목은 출력에 나열한다.
#   NORETURN  : 패닉·중단 경로. 여기로 가면 래퍼의 소거 자체가 실행되지 않으므로 깊이를 세지
#               않는다 (패닉 시 잔류는 이 검사의 범위 밖).
#   LIBC      : libc 함수. 호출마다 반환 주소 8 + LIBC_ALLOWANCE 를 더한다. mem* 는 스택을 쓰지
#               않는 leaf 이고 (glibc x86_64), malloc/free/syscall 류의 내부 프레임에는 모듈 비밀이
#               실리지 않는다 (포인터·길이만 받는다) — 그 프레임 깊이 자체는 세지 않는다.
#               호출은 GOT 간접이라 PLT 지연 바인딩(레지스터를 스택에 저장한다)을 거치지 않는다.
#   INDIRECT  : vtable 호출의 후보를 손으로 적은 표.
#   ALIAS     : 최종 링크 때 생기는 할당자 shim (`__rust_alloc` → std 기본 `__rdl_alloc`).
#               응용이 전역 할당자를 바꾸면 그 내부 깊이는 이 검사 밖이다.
#
# 검사하지 않는 것: x86_64 이외, debug/다른 opt-level 빌드, LTO·cdylib 로 다시 생성된 코드,
#   레지스터에 남는 값, 신호 처리기·커널이 쓰는 스택, 패닉/unwind 경로.

import argparse
import glob
import os
import re
import subprocess
import sys

LIBC_ALLOWANCE = 256
RED_ZONE = 128              # SysV x86_64: 호출하지 않는 구간에서는 rsp 아래 128 byte 를 쓸 수 있다

LIBC = {
    "memcpy", "memmove", "memset", "memcmp", "bcmp", "strlen",
    "malloc", "calloc", "realloc", "free", "posix_memalign",
    "getrandom", "getpid", "syscall", "open", "open64", "close", "read", "poll",
    "__errno_location", "__tls_get_addr", "pthread_mutex_lock", "pthread_mutex_unlock",
}

# demangle 된 이름(해시 제거) 기준. 모두 돌아오지 않는 함수.
NORETURN_PATTERNS = [
    r"^core::panicking::",
    r"^core::slice::index::slice_\w*fail",
    r"^core::slice::index::slice_index_fail",
    r"^core::slice::<impl \[T\]>::copy_from_slice::len_mismatch_fail",
    r"^core::slice::copy_from_slice_impl::len_mismatch_fail",
    r"^core::option::(unwrap_failed|expect_failed)$",
    r"^core::result::unwrap_failed$",
    r"^core::str::slice_error_fail",
    r"^core::cell::panic_already",
    r"^alloc::alloc::handle_alloc_error$",
    r"^alloc::raw_vec::(handle_error|capacity_overflow)$",
    r"^std::panicking::(begin_panic|rust_panic)",
    r"^std::process::abort$",
    r"^_Unwind_Resume$",
    r"^abort$",
    r"^__rust_alloc_error_handler$",
    r"^__rustc::__rust_alloc_error_handler$",
]
NORETURN_RE = re.compile("|".join(NORETURN_PATTERNS))

# 할당자 shim: (demangle 된 이름) → (실제 정의의 demangle 된 이름)
ALIAS = {
    "__rustc::__rust_alloc": "__rustc::__rdl_alloc",
    "__rustc::__rust_dealloc": "__rustc::__rdl_dealloc",
    "__rustc::__rust_realloc": "__rustc::__rdl_realloc",
    "__rustc::__rust_alloc_zeroed": "__rustc::__rdl_alloc_zeroed",
    "__rust_alloc": "__rdl_alloc",
    "__rust_dealloc": "__rdl_dealloc",
    "__rust_realloc": "__rdl_realloc",
    "__rust_alloc_zeroed": "__rdl_alloc_zeroed",
}
# 최종 링크 때 생기는 빈 함수 (본문이 `ret` 하나 — 스택을 쓰지 않는다).
SHIM_EMPTY = {"__rustc::__rust_no_alloc_shim_is_unstable_v2"}
# vtable 을 거치는 간접 호출 — 정적으로 풀 수 없어 손으로 적는다.
#   (호출자, 피연산자) → (구현이 있을 수 있는 crate 들, 대상 이름 정규식). 분석 대상 rlib 과 그
#   crate 들에서 정규식에 맞는 함수 **전부**를 후보로 삼는다 (없으면 FAIL).
#   표에 없는 간접 호출이 경로에 생기면 FAIL — 그때 disassembly 를 보고 항목을 추가할 것.
INDIRECT = {
    # ml-kem 0.3 `FieldElementReader { xof: &mut dyn XofReader }` — vtable[3] = XofReader::read.
    ("<ml_kem::algebra::sample_ntt::FieldElementReader>::next", "*0x18(%rax)"):
        (("sha3", "digest", "ml_kem"), r"^<.+ as digest::XofReader>::read$"),
}
# 호출 그래프를 풀 때 읽는 sysroot crate (백트레이스·시험 전용 crate 는 읽지 않는다 — 그쪽으로
# 가는 호출이 있으면 "정의를 찾지 못한 호출 대상" 으로 FAIL 한다).
SYSROOT_CRATES = ("std", "core", "alloc", "std_detect", "compiler_builtins", "libc", "hashbrown", "cfg_if")

HDR_RE = re.compile(r"^([0-9a-f]+) <(.+)>:$")
SYM_RE = re.compile(r"^([0-9a-f]{16}) (.{7}) (\S+)\t[0-9a-f]{16} (?:\.hidden |\.protected |\.internal )?(\S+)$")
INS_RE = re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
REL_RE = re.compile(r"^\s+([0-9a-f]+): (R_X86_64_\w+)\s+(\S+?)([+-]0x[0-9a-f]+)?$")
TGT_RE = re.compile(r"^([0-9a-f]+) <(.+?)(\+0x[0-9a-f]+)?>$")
HASH_RE = re.compile(r"\[[0-9a-f]{6,16}\]")
REGS64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}


class Func:
    __slots__ = ("name", "obj", "sec", "addr", "ins", "frame", "pushes", "calls", "tails", "issues", "end", "done")

    def __init__(self, name, obj, sec, addr):
        self.name, self.obj, self.sec, self.addr = name, obj, sec, addr
        self.ins = []        # (addr, text, [(reltype, sym, addend)])
        self.frame = 0
        self.pushes = 0
        self.done = False
        self.calls = []      # ("sym", name) | ("local", sec, addr) | ("indirect", 피연산자, addr)
        self.tails = []
        self.issues = []
        self.end = addr


def run_objdump(path):
    p = subprocess.run(["objdump", "-dr", "-t", "--no-show-raw-insn", path],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return p.stdout


def parse(path, funcs, by_name, by_loc):
    """objdump 출력 → Func 목록. by_name: 심볼 → [(obj, sec, addr)] (mergefunc 별칭 포함),
    by_loc: (obj, sec, addr) → Func."""
    out = run_objdump(path)
    if not out.strip():
        return 0
    obj = sec = cur = None
    n = 0
    for line in out.split("\n"):
        if not line:
            continue
        c = line[0]
        if c == " " or c == "\t":
            if cur is None:
                continue
            m = INS_RE.match(line)
            if m:
                a = int(m.group(1), 16)
                cur.ins.append((a, m.group(2).split("#")[0].strip(), []))
                cur.end = a
                continue
            m = REL_RE.match(line)
            if m and cur.ins:
                add = int(m.group(4), 16) if m.group(4) else 0
                cur.ins[-1][2].append((m.group(2), m.group(3), add))
            continue
        m = SYM_RE.match(line)
        if m:
            if "F" in m.group(2) and m.group(3) != "*UND*":
                by_name.setdefault(m.group(4), []).append((obj, m.group(3), int(m.group(1), 16)))
            continue
        m = HDR_RE.match(line)
        if m:
            cur = Func(m.group(2), obj, sec, int(m.group(1), 16))
            funcs.append(cur)
            by_loc[(obj, sec, cur.addr)] = cur
            n += 1
        elif line.startswith("Disassembly of section "):
            sec = line[len("Disassembly of section "):].rstrip(":")
            cur = None
        elif "file format" in line:
            obj = path + ":" + line.split(":")[0]
            sec = cur = None
    return n


def imm(s):
    v = int(s, 16)
    return v - (1 << 64) if v >= (1 << 63) else v


def reg64(r):
    """레지스터 이름(% 없이) → 64-bit 이름. 일반 레지스터가 아니면 None."""
    if r in REGS64:
        return r
    m = re.match(r"^e(ax|bx|cx|dx|si|di|bp)$", r)
    if m:
        return "r" + m.group(1)
    m = re.match(r"^(ax|bx|cx|dx|si|di|bp)$", r)
    if m:
        return "r" + m.group(1)
    m = re.match(r"^(a|b|c|d)[lh]$", r)
    if m:
        return "r" + m.group(1) + "x"
    m = re.match(r"^(si|di|bp)l$", r)
    if m:
        return "r" + m.group(1)
    m = re.match(r"^(r(?:8|9|1[0-5]))[dwb]$", r)
    if m:
        return m.group(1)
    return None


NOWRITE = ("cmp", "test", "push", "call", "jmp", "ret", "nop", "ud2", "int3", "bt ", "btq", "btl",
           "prefetch", "vptest", "ptest", "comis", "ucomis", "vcomis", "vucomis")
IMPLICIT = (
    (("mul", "imul", "div", "idiv", "cqto", "cltd", "cltq", "cwtl", "cwtd", "rdtsc", "xgetbv", "lahf"), ("rax", "rdx")),
    (("cpuid",), ("rax", "rbx", "rcx", "rdx")),
    (("rep", "repz", "repnz", "movs", "stos", "lods", "scas", "cmps"), ("rsi", "rdi", "rcx", "rax")),
    (("syscall",), ("rax", "rcx", "r11")),
    (("cmpxchg", "xadd", "xchg"), ("rax", "rdx", "rbx", "rcx")),
)
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
TERMINATORS = ("jmp", "ret", "ud2")


def written_regs(mn, ops):
    """명령이 값을 바꾸는 64-bit 일반 레지스터 (보수적 — 많이 잡아도 된다)."""
    out = set()
    for (mns, regs) in IMPLICIT:
        if mn.startswith(mns):
            out.update(regs)
    if mn.startswith(NOWRITE) or mn.startswith("j"):
        return out
    opl = [o.strip() for o in re.split(r",(?![^()]*\))", ops)] if ops else []
    cand = opl[-1:]
    if mn.startswith(("xchg", "xadd", "cmpxchg")):
        cand = opl
    elif mn.startswith("mulx"):
        cand = opl[-2:]
    for o in cand:
        if o.startswith("%"):
            r = reg64(o[1:])
            if r:
                out.add(r)
    return out


def split_ins(text):
    parts = text.split(None, 1)
    mn = parts[0] if parts else ""
    ops = parts[1].strip() if len(parts) > 1 else ""
    while mn in ("lock", "notrack", "bnd", "data16", "cs", "ds", "rex.W", "rex") and ops:
        parts = ops.split(None, 1)
        mn = parts[0]
        ops = parts[1].strip() if len(parts) > 1 else ""
    return mn, ops


def is_pad(text):
    mn = split_ins(text)[0]
    return mn.startswith("nop") or mn == "int3" or text.startswith(("xchg   %ax,%ax", "data16", "cs nop"))


def got_dataflow(f):
    """각 명령 직전에 '어느 레지스터가 어느 GOT 심볼(함수 주소)을 담는가' — 전진 데이터 흐름.
    상태: {reg: frozenset(심볼)} (없는 레지스터 = 모름). 합류 = 양쪽 다 알 때만 합집합."""
    n = len(f.ins)
    idx_of = {a: i for i, (a, _t, _r) in enumerate(f.ins)}
    info = []
    for i, (addr, text, rels) in enumerate(f.ins):
        mn, ops = split_ins(text)
        succ, kind = [], None
        gsym = copy = None
        wr = written_regs(mn, ops)
        if mn in ("mov", "movq") and "(%rip)" in ops and len(wr) == 1:
            for (rt, sym, _a) in rels:
                if "GOTPCREL" in rt:
                    gsym = sym
        m = re.match(r"^%(\w+),%(\w+)$", ops)
        if mn in ("mov", "movq") and m and m.group(1) in REGS64 and m.group(2) in REGS64:
            copy = (m.group(2), m.group(1))
        is_call = mn in ("call", "callq")
        is_jmp = mn.startswith("j")
        term = mn.startswith(TERMINATORS) or mn in ("hlt", "int3")
        if is_jmp and not ops.startswith("*"):
            m = TGT_RE.match(ops)
            has_rel = any(rt in ("R_X86_64_PLT32", "R_X86_64_PC32") for (rt, _s, _a) in rels)
            if m and not has_rel and int(m.group(1), 16) in idx_of:
                succ.append(idx_of[int(m.group(1), 16)])
        if is_jmp and ops.startswith("*"):
            if "(%rip)" in ops and any("GOTPCREL" in rt for (rt, _s, _a) in rels):
                pass      # `jmp *sym@GOTPCREL(%rip)` — GOT 를 거친 꼬리 호출. 함수 안 후속 없음.
            else:
                # ("ijmp", 레지스터 또는 None) — `jmp *%reg` 이면 그 레지스터를 기억한다.
                kind = ("ijmp", ops[2:] if ops[1:2] == "%" and ops[2:] in REGS64 else None)
        if not term and i + 1 < n:
            succ.append(i + 1)
        info.append((wr, gsym, copy, is_call, succ, kind))

    def transfer(i, s):
        wr, gsym, copy, is_call, _succ, _k = info[i]
        t = dict(s)
        if is_call:
            for r in CALLER_SAVED:
                t.pop(r, None)
            return t
        if gsym:
            t[next(iter(wr))] = frozenset((gsym,))
            return t
        if copy:
            if copy[1] in t:
                t[copy[0]] = t[copy[1]]
            else:
                t.pop(copy[0], None)
            return t
        for r in wr:
            t.pop(r, None)
        return t

    def meet(a, b):
        if a is None:
            return b
        return {r: a[r] | b[r] for r in a if r in b}

    state = [None] * n
    work = []

    def push(i, s):
        new = meet(state[i], s)
        if new != state[i]:
            state[i] = new
            work.append(i)

    def run():
        while work:
            i = work.pop()
            out = transfer(i, state[i])
            kind = info[i][5]
            if kind is not None:
                # `jmp *%reg` 의 레지스터가 이 지점에서 (모든 경로의 합류로) GOT 함수 주소이면
                # 다른 함수로의 **꼬리 호출** — 함수 안에 후속 명령이 없다. 그렇지 않으면 점프
                # 테이블일 수 있고 목적지를 알 수 없다 → 모든 명령으로 전파한다.
                # 상태는 합류로 줄어들기만 하고, 줄어들어 레지스터가 빠지면 이 명령이 다시
                # 처리되어 그때 전파한다 (단조 — 고정점이 유효하다).
                if kind[1] is None or kind[1] not in state[i]:
                    for j in range(n):
                        push(j, out)
            for j in info[i][4]:
                push(j, out)

    if n:
        # 정적 선행자가 있는 명령 (분기 목적지, 종결이 아닌 명령의 다음). 이런 명령은 landing
        # pad 가 아니다 — 선행자가 도달되면 정상 전파로 상태를 받는다. 무조건 jmp 뒤에 놓인
        # 루프 블록을 landing pad 로 보고 빈 상태로 씨를 뿌리면, 그 블록으로 들어오는 실제
        # 경로가 실어 오는 GOT 바인딩이 합류에서 지워진다 (정밀도 손실 → 풀 수 있는 간접
        # 호출이 "대상을 정할 수 없음" 이 된다).
        # 정렬용 nop 는 실행되지 않으므로 선행자로 치지 않는다 (그 nop 자신에게 실제 선행자가
        # 있을 때만) — `jmp X; nop…; <landing pad>` 의 landing pad 는 여전히 선행자가 없다.
        pad = [is_pad(t) for (_a, t, _r) in f.ins]
        has_pred = [False] * n
        for i in range(n):
            if not pad[i]:
                for j in info[i][4]:
                    has_pred[j] = True
        for i in range(n):               # nop 의 흘러내림은 앞에서부터 한 번이면 충분
            if pad[i] and has_pred[i]:
                for j in info[i][4]:
                    has_pred[j] = True
        push(0, {})
        run()
        # landing pad (unwind 정리 블록): 선행자가 없다. 어느 호출에서든 올 수 있으므로
        # 모든 호출 직후 상태(callee-saved 만 유지)의 합류로 시작한다.
        while True:
            # 정렬용 nop 는 실행되지 않는다 — 건너뛰고 그 앞 명령이 종결/호출인지를 본다.
            orphans = []
            for i in range(1, n):
                if state[i] is not None or is_pad(f.ins[i][1]) or has_pred[i]:
                    continue
                k = i - 1
                while k > 0 and is_pad(f.ins[k][1]):
                    k -= 1
                if state[k] is not None or split_ins(f.ins[k][1])[0].startswith(TERMINATORS + ("call",)):
                    orphans.append(i)
            if not orphans:
                break
            seed = None
            for i in range(n):
                if info[i][3] and state[i] is not None:
                    seed = meet(seed, transfer(i, state[i]))
            if seed is None:
                seed = {}
            for i in orphans:
                push(i, seed)
            run()
    return state


def is_jump_table(f, idx, reg):
    """`movslq (%base,%i,4),%reg; add %base,%reg; jmp *%reg` 꼴인지 (앞 8 명령 안)."""
    seen_add = False
    for k in range(idx - 1, max(idx - 9, -1), -1):
        t = f.ins[k][1]
        if re.match(r"^add\s+%r\w+,%" + reg + "$", t):
            seen_add = True
        elif re.match(r"^movs(lq|xd)\s+\(%r\w+,%r\w+,4\),%" + reg + "$", t):
            return seen_add
    return False


def analyse(f):
    """프레임 크기와 호출/꼬리 호출 간선을 뽑는다."""
    frame = 0
    probe_loop = False
    last_imm = {}                 # reg → 직전 `mov $N,%reg`
    pending = []                  # (is_call, reg, idx)

    for idx, (addr, text, rels) in enumerate(f.ins):
        mn, ops = split_ins(text)

        # ---- 스택 포인터 ----
        if mn in ("push", "pushq", "pushf", "pushfq"):
            frame += 8
            f.pushes += 1
        elif ops.endswith(",%rsp"):
            src = ops[: -len(",%rsp")]
            m = re.match(r"^\$(0x[0-9a-f]+)$", src)
            if mn in ("sub", "subq") and m:
                v = imm(m.group(1))
                if probe_loop and v == 0x1000:
                    pass          # probe 루프 본문 — 전체 크기는 r11 계산에서 이미 더했다
                elif v > 0:
                    frame += v
            elif mn in ("add", "addq") and m:
                v = imm(m.group(1))
                if v < 0:
                    frame += -v
            elif mn in ("sub", "subq") and re.match(r"^%r\w+$", src):
                r = reg64(src[1:])
                if r in last_imm:
                    frame += last_imm[r]      # __rust_probestack 식: mov $N,%eax; call; sub %rax,%rsp
                else:
                    f.issues.append("동적 스택 할당 `%s` @%x" % (text, addr))
            elif mn in ("lea", "leaq"):
                m2 = re.match(r"^(-?)(0x[0-9a-f]+)\(%rsp\)$", src)
                if m2:
                    if m2.group(1):
                        frame += int(m2.group(2), 16)
                elif re.match(r"^-?(0x[0-9a-f]+)?\(%rbp\)$", src):
                    pass          # 프레임 복원
                else:
                    f.issues.append("모르는 rsp 조작 `%s` @%x" % (text, addr))
            elif mn in ("and", "andq") and m:
                v = imm(m.group(1))
                frame += (-v) - 1 if v < 0 else 0   # 정렬로 최대 (align-1) 더 내려간다
            elif mn in ("mov", "movq") and src == "%rbp":
                pass              # 프레임 복원
            elif mn in ("cmp", "cmpq", "test"):
                pass
            else:
                f.issues.append("모르는 rsp 조작 `%s` @%x" % (text, addr))
        elif mn in ("pop", "popq") and ops == "%rsp":
            f.issues.append("모르는 rsp 조작 `%s` @%x" % (text, addr))

        # inline probe 루프: mov %rsp,%r11; sub $N,%r11; (sub $0x1000,%rsp; movq $0,(%rsp); cmp; jne)
        if mn in ("sub", "subq") and ops.endswith(",%r11") and idx > 0 and \
                re.match(r"^movq?\s+%rsp,%r11$", f.ins[idx - 1][1]):
            m = re.match(r"^\$(0x[0-9a-f]+),%r11$", ops)
            if m:
                frame += imm(m.group(1))
                probe_loop = True
            else:
                f.issues.append("모르는 probe 루프 `%s` @%x" % (text, addr))
        elif probe_loop and mn in ("jne", "jb", "ja", "jnz"):
            probe_loop = False

        # 즉치 추적 (__rust_probestack 크기)
        m = re.match(r"^\$(0x[0-9a-f]+),%(\w+)$", ops)
        if mn in ("mov", "movl", "movq", "movabs") and m and reg64(m.group(2)):
            last_imm[reg64(m.group(2))] = imm(m.group(1))
        elif mn not in ("call", "callq", "sub", "subq"):
            for r in written_regs(mn, ops):
                last_imm.pop(r, None)

        # ---- 제어 이동 ----
        is_call = mn in ("call", "callq")
        is_jmp = mn.startswith("j")
        if not (is_call or is_jmp):
            continue
        edges = f.calls if is_call else f.tails
        if ops.startswith("*"):
            tgt = ops[1:]
            if tgt.endswith("(%rip)"):
                syms = [s for (rt, s, _a) in rels if "GOTPCREL" in rt]
                if syms:
                    edges.append(("sym", syms[0]))
                else:
                    rs = [s for (_rt, s, _a) in rels]
                    f.issues.append("간접 %s (메모리, GOT 아님: %s) @%x" % (mn, ",".join(rs) or "재배치 없음", addr))
            elif tgt.startswith("%") and tgt[1:] in REGS64:
                pending.append((is_call, tgt[1:], idx))
            else:
                edges.append(("indirect", ops, addr))
            continue
        # 직접 call/jmp
        relsyms = [(rt, s, a) for (rt, s, a) in rels if rt in ("R_X86_64_PLT32", "R_X86_64_PC32")]
        if relsyms:
            _rt, s, a = relsyms[0]
            if s.startswith(".text") or s.startswith(".ltext"):
                edges.append(("local", s, a + 4))
            else:
                edges.append(("sym", s))
            continue
        m = TGT_RE.match(ops)
        if not m:
            f.issues.append("해석 못 한 %s `%s` @%x" % (mn, ops, addr))
            continue
        ta = int(m.group(1), 16)
        if f.addr <= ta <= f.end and not is_call:
            continue              # 함수 안 분기
        edges.append(("local", f.sec, ta))

    # 레지스터 간접 호출 — GOT 에서 읽어 온 함수 주소인지 데이터 흐름으로 확인.
    if pending:
        state = got_dataflow(f)
        for (is_call, reg, idx) in pending:
            addr, text, _ = f.ins[idx]
            edges = f.calls if is_call else f.tails
            s = state[idx]
            if s is not None and reg in s:
                for sym in sorted(s[reg]):
                    edges.append(("sym", sym))
            elif not is_call and is_jump_table(f, idx, reg):
                pass              # switch 점프 테이블 — 함수 안 분기
            else:
                f.issues.append("간접 %s `%s` — 대상을 정할 수 없음 @%x" % ("call" if is_call else "jmp", text, addr))

    # 마지막 명령이 무조건 이동이 아니면 다음 심볼로 흘러내린다 (손으로 쓴 asm).
    if f.ins:
        lm = split_ins(f.ins[-1][1])[0]
        if not (lm.startswith(("ret", "jmp", "ud2", "int3", "hlt", "nop", "call", "xchg", "lea", "syscall")) or lm == "(bad)"):
            f.issues.append("함수 끝이 반환/이동이 아님 (`%s`)" % f.ins[-1][1])
    f.frame = frame
    f.done = True


class Graph:
    def __init__(self):
        self.funcs, self.by_name, self.by_loc = [], {}, {}
        self.dem = {}
        self.by_dem = None
        self.loaded = []
        self.avail = {}           # crate 이름 → 아직 읽지 않은 rlib 경로들
        self.zero_writers = set()
        self.used_libc, self.used_noreturn, self.used_alias, self.used_indirect = set(), set(), set(), set()
        self.memo, self.best, self.onstack = {}, {}, []
        self.errors = set()

    def load(self, path):
        n = parse(path, self.funcs, self.by_name, self.by_loc)
        self.loaded.append((path, n))
        return n

    def offer(self, path):
        """필요해지면 읽을 rlib 을 등록한다 (lib<crate>-<hash>.rlib)."""
        crate = re.sub(r"^lib", "", os.path.basename(path))
        crate = re.sub(r"(-[0-9a-f]+)?\.rlib$", "", crate)
        self.avail.setdefault(crate, []).append(path)

    def ensure(self, crates):
        """crate 이름들의 rlib 을 읽는다. 새로 읽은 것이 있으면 True."""
        got = False
        for c in crates:
            for path in self.avail.pop(c, ()):
                if self.load(path):
                    got = True
        if got:
            self.by_dem = None
        return got

    def d(self, name):
        """demangle (해시 제거)."""
        if name not in self.dem:
            self.demangle([name])
        return self.dem[name]

    def demangle(self, names):
        names = [n for n in names if n not in self.dem]
        if not names:
            return
        p = subprocess.run(["c++filt"], input="\n".join(names) + "\n", stdout=subprocess.PIPE, text=True)
        outs = p.stdout.split("\n")
        for n, dn in zip(names, outs):
            self.dem[n] = HASH_RE.sub("", dn)

    def find(self, pattern):
        """demangle 된 이름이 정확히 pattern 인 함수들 (별칭 포함, 중복 제거)."""
        if self.by_dem is None:
            self.demangle(sorted(self.by_name))
            self.by_dem = {}
            for n, locs in self.by_name.items():
                for loc in locs:
                    g = self.by_loc.get(loc)
                    if g is not None:
                        self.by_dem.setdefault(self.dem[n], set()).add(g)
        return sorted(self.by_dem.get(pattern, ()), key=lambda g: (g.obj, g.addr))

    def an(self, f):
        if not f.done:
            analyse(f)
            self.demangle([e[1] for e in f.calls + f.tails if e[0] == "sym"] + [f.name])
        return f

    def resolve(self, f, edge):
        """간선 → ("funcs", [Func]) | ("leaf", bytes, 이름) | ("skip",) | ("unresolved", 이름)"""
        if edge[0] == "local":
            g = self.by_loc.get((f.obj, edge[1], edge[2]))
            if g is None:
                # 다른 심볼 한가운데로 가는 호출은 풀지 않는다.
                return ("unresolved", "%s+0x%x (%s)" % (edge[1], edge[2], f.obj.rsplit("/", 1)[-1]))
            return ("funcs", [g])
        if edge[0] == "indirect":
            key = (self.d(f.name), edge[1])
            crates, pat = INDIRECT.get(key, (None, None))
            if pat is None:
                return ("unresolved", "간접 호출 `%s` @%x (vtable/함수 포인터 — INDIRECT 표에 없음)" % (edge[1], edge[2]))
            self.ensure(crates)
            self.find("")
            cands = sorted({h for dn, hs in self.by_dem.items() if re.search(pat, dn) for h in hs}, key=lambda h: (h.obj, h.addr))
            if not cands:
                return ("unresolved", "간접 호출 `%s` 의 후보 %s 가 없음" % (edge[1], pat))
            self.used_indirect.add("%s `%s` → %s" % (key[0], key[1], ", ".join(sorted({self.d(h.name) for h in cands}))))
            return ("funcs", cands)
        name = edge[1]
        dn = self.d(name)
        if NORETURN_RE.search(dn):
            self.used_noreturn.add(dn)
            return ("skip",)
        if dn in SHIM_EMPTY:
            return ("skip",)
        if name in LIBC:
            self.used_libc.add(name)
            return ("leaf", LIBC_ALLOWANCE, name)
        locs = self.by_name.get(name)
        if not locs and dn not in ALIAS:
            # 이름에 나오는 crate 의 rlib 을 읽어 본다. 그래도 없으면 남은 것을 전부 읽는다.
            if self.ensure(sorted(set(re.findall(r"([A-Za-z_][A-Za-z0-9_]*)::", dn)))):
                locs = self.by_name.get(name)
            if not locs and self.ensure(sorted(self.avail)):
                locs = self.by_name.get(name)
        if not locs and dn in ALIAS:
            self.ensure(["std"])
            cands = self.find(ALIAS[dn])
            if cands:
                self.used_alias.add("%s → %s" % (dn, ALIAS[dn]))
                return ("funcs", cands)
        if locs:
            same = [l for l in locs if l[0] == f.obj]
            cands = []
            for l in (same or locs):
                g = self.by_loc.get(l)
                if g is None:
                    return ("unresolved", "%s (심볼은 있으나 본문을 읽지 못함)" % dn)
                if g not in cands:
                    cands.append(g)
            return ("funcs", cands)
        return ("unresolved", dn)

    def depth(self, f):
        """f 의 반환 주소 아래로 쓰는 최대 바이트. 재귀·미해결은 self.errors 에 쌓는다."""
        if f in self.memo:
            return self.memo[f]
        if f in self.onstack:
            cyc = self.onstack[self.onstack.index(f):] + [f]
            self.errors.add("재귀: " + " → ".join(self.d(g.name) for g in cyc))
            return 0
        self.an(f)
        self.onstack.append(f)
        for msg in f.issues:
            self.errors.add("%s: %s" % (self.d(f.name), msg))
        if f in self.zero_writers:
            # 소거 함수: 프레임에 0 만 남긴다. 0 이 아닌 것은 꼭대기의 push (저장한 레지스터) 뿐.
            for e in f.calls + f.tails:
                r = self.resolve(f, e)
                if not (r[0] == "leaf" and r[2] == "memset") and r[0] != "skip":
                    self.errors.add("%s: 소거 함수가 memset 이외를 호출함" % self.d(f.name))
            self.onstack.pop()
            self.memo[f] = 8 * f.pushes
            self.best[f] = None
            return self.memo[f]
        best, via = f.frame + RED_ZONE, None
        for (edges, is_call) in ((f.calls, True), (f.tails, False)):
            for e in edges:
                r = self.resolve(f, e)
                if r[0] == "skip":
                    continue
                if r[0] == "unresolved":
                    self.errors.add("%s: 정의를 찾지 못한 호출 대상 %s" % (self.d(f.name), r[1]))
                    continue
                if r[0] == "leaf":
                    cands = [(r[1], r[2])]
                else:
                    cands = [(self.depth(g), g) for g in r[1]]
                for (dd, who) in cands:
                    tot = f.frame + 8 + dd if is_call else dd
                    if tot > best:
                        best, via = tot, who
        self.onstack.pop()
        self.memo[f] = best
        self.best[f] = via
        return best

    def chain(self, f):
        out = []
        while isinstance(f, Func):
            fr = 8 * f.pushes if f in self.zero_writers else f.frame
            out.append((self.d(f.name) + (" (소거 함수 — 0 만 남김)" if f in self.zero_writers else ""), fr, self.memo.get(f, 0)))
            f = self.best.get(f)
        if isinstance(f, str):
            out.append((f + " (libc 허용치)", LIBC_ALLOWANCE, LIBC_ALLOWANCE))
        return out

    def reachable(self, f):
        seen, todo = set(), [f]
        while todo:
            g = todo.pop()
            if g in seen:
                continue
            seen.add(g)
            if g in self.zero_writers:
                continue
            self.an(g)
            for e in g.calls + g.tails:
                r = self.resolve(g, e)
                if r[0] == "funcs":
                    todo.extend(r[1])
        return seen


def scrub_cover(f):
    """소거 함수가 호출자 rsp 아래로 덮는 범위 (꼭대기, 바닥, memset 길이, 반환주소+push). 못 읽으면 None."""
    pushes = 0
    lea = {}
    length = buf = None
    found = False
    for (addr, text, rels) in f.ins:
        if any(s == "memset" for (_rt, s, _a) in rels):
            found = True
            break
        if text.startswith("push"):
            pushes += 1
        m = re.match(r"^lea\s+(0x[0-9a-f]+)?\(%rsp\),%(\w+)$", text)
        if m:
            lea[m.group(2)] = int(m.group(1), 16) if m.group(1) else 0
        m = re.match(r"^mov\s+%rsp,%(\w+)$", text)
        if m:
            lea[m.group(1)] = 0
        m = re.match(r"^mov\s+%(\w+),%rdi$", text)
        if m and m.group(1) in lea:
            buf = lea[m.group(1)]
        if "rdi" in lea:
            buf = lea["rdi"]
        m = re.match(r"^mov\s+\$(0x[0-9a-f]+),%[er]dx$", text)
        if m:
            length = int(m.group(1), 16)
    if not found or length is None or buf is None or pushes != f.pushes:
        return None
    lo = 8 + f.frame - buf                 # 버퍼 바닥 (호출자 rsp 아래 거리)
    hi = lo - length                       # 버퍼 꼭대기
    return (hi, lo, length, 8 + 8 * pushes)


def main():
    ap = argparse.ArgumentParser(description="release rlib 의 정적 최악 스택 깊이")
    ap.add_argument("--rlib", action="append", default=[], help="분석할 rlib (여러 번)")
    ap.add_argument("--deps-dir", help="의존 crate rlib 디렉터리 ($CARGO_TARGET_DIR/release/deps)")
    ap.add_argument("--sysroot-lib", help="std/core/alloc rlib 디렉터리 (기본: rustc --print sysroot 에서)")
    ap.add_argument("--entry", action="append", default=[], help="깊이를 잴 함수 (demangle 된 전체 이름, 여러 번)")
    ap.add_argument("--scrub", help="소거 함수 (demangle 된 전체 이름) — 그 호출 직전에 불린 함수를 진입점으로 삼는다")
    ap.add_argument("--zero-writer", action="append", default=[],
                    help="경로 안에서 불리는 다른 소거 함수 — 프레임에 0 만 남기므로 깊이에 push 만 센다")
    ap.add_argument("--raw", action="store_true", help="소거 함수도 보통 함수처럼 프레임 전체를 센다 (실행 측정과 대조용)")
    ap.add_argument("--all-callees", action="store_true",
                    help="--scrub 와 함께: 소거를 부르는 함수가 부르는 모든 함수를 진입점으로 삼는다 (프레임이 있는 래퍼용 상한)")
    ap.add_argument("--expect-entries", type=int, help="--scrub 로 찾은 진입점 수가 이 값이 아니면 FAIL")
    ap.add_argument("--min-margin", type=lambda s: int(s, 0), default=0, help="소거 범위 − 깊이 의 하한 (byte)")
    ap.add_argument("--chain", action="store_true", help="가장 깊은 호출 사슬을 출력")
    a = ap.parse_args()

    g = Graph()
    fail = False

    def bad(msg):
        nonlocal fail
        fail = True
        print("FAIL: " + msg)

    for r in a.rlib:
        if not os.path.isfile(r) or g.load(r) == 0:
            bad("rlib 을 읽지 못함: %s" % r)
    if a.deps_dir:
        deps = sorted(glob.glob(os.path.join(a.deps_dir, "*.rlib")))
        main_names = {os.path.basename(r).split(".")[0] for r in a.rlib}
        deps = [p for p in deps if re.split(r"[-.]", os.path.basename(p))[0] not in main_names]
        if not deps:
            bad("의존 rlib 없음: %s" % a.deps_dir)
        for p in deps:
            g.offer(p)
    sysroot = a.sysroot_lib
    if not sysroot:
        try:
            sr = subprocess.run(["rustc", "--print", "sysroot"], stdout=subprocess.PIPE, text=True).stdout.strip()
            host = subprocess.run(["rustc", "-vV"], stdout=subprocess.PIPE, text=True).stdout
            trip = re.search(r"^host: (\S+)", host, re.M).group(1)
            sysroot = os.path.join(sr, "lib", "rustlib", trip, "lib")
        except Exception:
            sysroot = None
    nsys = 0
    if sysroot:
        for stem in SYSROOT_CRATES:
            for p in sorted(glob.glob(os.path.join(sysroot, "lib" + stem + "-*.rlib"))):
                g.offer(p)
                nsys += 1
    if nsys == 0:
        bad("sysroot rlib (std/core/alloc) 이 없음: %s" % sysroot)
    if fail:
        return 1

    entries = []
    cover = None
    if a.scrub:
        sf = g.find(a.scrub)
        if len(sf) != 1:
            bad("소거 함수 심볼 %d 개 (1 개여야 함): %s" % (len(sf), a.scrub))
            return 1
        sf = g.an(sf[0])
        cover = scrub_cover(sf)
        if cover is None:
            bad("소거 함수의 덮는 범위를 읽지 못함 (push/lea/memset 꼴이 아님): %s" % a.scrub)
            return 1
        hi, lo, length, top = cover
        print("소거 %s: memset 0x%x byte — 호출자 rsp 아래 [%d, %d) byte 를 0 으로 덮음"
              % ("::".join(a.scrub.split("::")[-2:]), length, hi, lo))
        if hi > top:
            bad("소거 버퍼 꼭대기(%d)와 소거 함수의 반환 주소·push(%d) 사이에 덮이지 않는 틈" % (hi, top))
        if not a.raw:
            g.zero_writers.add(sf)
        # 소거 함수를 부르는 래퍼: 그 호출 직전의 직접 호출이 소거 대상 진입점.
        scrub_names = {n for n in g.by_name if g.dem[n] == a.scrub}
        callers = set()
        for w in list(g.funcs):
            prev = None
            pend_all = []
            if a.all_callees and not any(s in scrub_names for (_a, _t, rels) in w.ins for (_rt, s, _ad) in rels):
                continue
            for (addr, text, rels) in w.ins:
                if not text.startswith("call"):
                    continue
                if not rels:
                    prev = None       # 레지스터 간접 호출 — 진입점으로 삼을 수 없다
                    continue
                syms = [(s, ad) for (rt, s, ad) in rels if rt.startswith(("R_X86_64_PLT32", "R_X86_64_PC32", "R_X86_64_GOTPCREL"))]
                if not syms:
                    prev = None
                    continue
                s, ad = syms[0]
                if a.all_callees:
                    if s not in scrub_names:
                        r = g.resolve(w, ("local", s, ad + 4) if s.startswith(".text") else ("sym", s))
                        if r[0] == "funcs":
                            pend_all.extend(r[1])
                    else:
                        entries.extend(pend_all)
                        callers.add(g.d(w.name))
                    continue
                if s in scrub_names:
                    if prev is None:
                        bad("%s: 소거 호출 앞에 직접 호출이 없음" % g.d(w.name))
                    else:
                        r = g.resolve(w, prev)
                        if r[0] == "funcs" and len(r[1]) == 1:
                            entries.append(r[1][0])
                        else:
                            bad("%s: 소거 직전 호출 대상을 정하지 못함" % g.d(w.name))
                    prev = None
                elif s.startswith(".text"):
                    prev = ("local", s, ad + 4)
                else:
                    prev = ("sym", s)
        if a.all_callees:
            print("소거를 부르는 함수 %d 개: %s" % (len(callers), ", ".join(sorted(callers))))
        if a.expect_entries is not None and len(set(entries)) != a.expect_entries:
            bad("소거 대상 진입점 %d 개 (기대 %d 개)" % (len(set(entries)), a.expect_entries))
    for z in a.zero_writer:
        zs = g.find(z)
        if len(zs) != 1:
            bad("--zero-writer 심볼 %d 개 (1 개여야 함): %s" % (len(zs), z))
        elif not a.raw:
            g.zero_writers.add(zs[0])
    for e in a.entry:
        fs = g.find(e)
        if len(fs) != 1:
            bad("진입점 심볼 %d 개 (1 개여야 함): %s" % (len(fs), e))
            continue
        entries.append(fs[0])
    if not entries:
        bad("진입점 없음")
        return 1

    sys.setrecursionlimit(20000)
    worst = 0
    reach = set()
    for f in sorted(set(entries), key=lambda f: g.d(f.name)):
        dep = 8 + g.depth(f)
        worst = max(worst, dep)
        nm = g.d(f.name)
        rs = g.reachable(f)
        reach |= rs
        line = "  %-62s 깊이 %6d byte (0x%x), 도달 함수 %d 개" % (nm, dep, dep, len(rs))
        if cover is not None:
            line += ", 여유 %d" % (cover[1] - dep)
        print(line)
        if a.chain:
            for (n, fr, dd) in g.chain(f):
                print("      frame %6d  남은 깊이 %6d  %s" % (fr, dd, n))
        if cover is not None and cover[1] - dep < a.min_margin:
            bad("%s: 소거 범위 %d byte − 깊이 %d byte = 여유 %d byte < 요구 %d byte"
                % (nm, cover[1], dep, cover[1] - dep, a.min_margin))
    for e in sorted(g.errors):
        bad(e)

    print("가정: libc 허용치 %d byte/호출 — %s" % (LIBC_ALLOWANCE, ", ".join(sorted(g.used_libc)) or "(없음)"))
    print("가정: 반환하지 않는 호출 대상 %d 종은 깊이 0 (패닉 시에는 소거도 실행되지 않는다)" % len(g.used_noreturn))
    if a.chain:
        for u in sorted(g.used_noreturn):
            print("      " + u)
    if g.zero_writers:
        print("가정: 소거 함수는 0 만 남긴다 — %s"
              % ", ".join(sorted("::".join(g.d(z.name).split("::")[-3:]) for z in g.zero_writers)))
    for u in sorted(g.used_indirect):
        print("가정: 간접 호출 %s" % u)
    if g.used_alias:
        print("가정: 할당자 shim %s" % "; ".join(sorted(g.used_alias)))
    print("분석: 도달 함수 %d 개 / 전체 %d 개 / rlib %d 개" % (len(reach), len(g.funcs), sum(1 for (_p, n) in g.loaded if n)))
    if cover is not None:
        print("최악 깊이 %d byte, 소거 범위 %d byte, 최소 여유 %d byte (요구 %d byte)"
              % (worst, cover[1], cover[1] - worst, a.min_margin))
    else:
        print("최악 깊이 %d byte" % worst)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
