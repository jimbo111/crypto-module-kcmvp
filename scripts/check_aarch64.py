#!/usr/bin/env python3
"""aarch64 기계어 검사 본체 — scripts/check_aarch64.sh 가 호출한다 (단독 실행도 가능).

입력: `llvm-objdump -d -r -C --no-show-raw-insn <rlib>` 결과 2 개 (기본 feature / kcavp feature).
출력: 속성마다 `[OK] …` 또는 `FAIL: …` 한 줄. 종료코드 0 = 전부 OK, 1 = FAIL 하나 이상.

x86-64 가드 5 종 (check_{ct_scalar_mul,key_schedule_residue,lea_hight_wipe,hmac_residue,
kex_residue}.sh) 과 **같은 심볼·같은 속성**을 AArch64 명령어로 다시 본다. 앵커(심볼·호출·
소거 시퀀스)를 못 찾으면 FAIL 이다 — 검사 없이 OK 를 내지 않는다.
"""
import re
import sys

# --------------------------------------------------------------------------- 파서
HDR = re.compile(r'^([0-9a-f]+) <(.*)>:$')
INS = re.compile(r'^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\s*(.*)$')
REL = re.compile(r'^\s+[0-9a-f]+:\s+((?:R_AARCH64|ARM64_RELOC)_[A-Z0-9_]+)\s+(.*)$')
MEMBER = re.compile(r'^.*\(([^()]+)\):\s+file format')
LLVM_SFX = re.compile(r' \(\.llvm\.[0-9]+\)$')
SECT = '\x00section:'
APPLE_SFX = re.compile(r'\.(16b|8b|4h|8h|2s|4s|1d|2d|1q)$')


class Ins:
    __slots__ = ('addr', 'mn', 'ops', 'rel')

    def __init__(self, addr, mn, ops):
        self.addr, self.mn, self.ops, self.rel = addr, mn, ops, []

    def __str__(self):
        return '%6x: %s %s' % (self.addr, self.mn, self.ops)


class Fn:
    def __init__(self, name):
        self.name, self.ins = name, []
        self._idx = None

    def index(self, addr):
        if self._idx is None:
            self._idx = {i.addr: n for n, i in enumerate(self.ins)}
        return self._idx.get(addr)


def load(path, symtab=None):
    """심볼 이름(demangle 됨, `.llvm.N` 접미사 제거) → Fn. 같은 이름은 첫 번째만.

    llvm-objdump 는 한 주소에 심볼이 여럿이면 하나만 머리줄로 찍는다 (`drop_glue::<T>` 와
    `<T as Drop>::drop`, Mach-O 의 `ltmp0`). symtab (`llvm-objdump -t -C`) 이 있으면
    (오브젝트, 섹션, 주소) 가 같은 이름을 모두 같은 본문에 연결한다."""
    alias = {}
    if symtab:
        member = None
        for line in open(symtab, errors='replace'):
            line = line.rstrip('\n')
            m = MEMBER.match(line)
            if m:
                member = m.group(1)
                continue
            m = re.match(r'^([0-9a-f]{16}) (.{7}) (\S+)\s+(.*)$', line)
            if not m or 'F' not in m.group(2):
                continue
            name = re.sub(r'^[0-9a-f]{16}\s+', '', m.group(4))
            name = re.sub(r'^\.hidden\s+', '', name).strip()
            if not name or re.match(r'^ltmp[0-9]+$', name):
                continue
            alias.setdefault((member, m.group(3), int(m.group(1), 16)), []).append(LLVM_SFX.sub('', name))
    fns, cur, member, section = {}, None, None, None
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        m = MEMBER.match(line)
        if m:
            member, cur = m.group(1), None
            continue
        if line.startswith('Disassembly of section '):
            section = line[len('Disassembly of section '):].rstrip(':')
            continue
        m = HDR.match(line)
        if m:
            cur = Fn(LLVM_SFX.sub('', m.group(2)))
            names = [cur.name] + alias.get((member, section, int(m.group(1), 16)), [])
            real = [x for x in names if not re.match(r'^ltmp[0-9]+$', x)]
            if real:
                cur.name = real[0]
            for x in real:
                fns.setdefault(x, cur)
            if section and section.startswith('.text.'):
                fns.setdefault(SECT + section, cur)      # ELF 지역 재배치 대상 = 섹션 이름
            continue
        if cur is None:
            continue
        m = REL.match(line)
        if m:
            if cur.ins:
                cur.ins[-1].rel.append((m.group(1), m.group(2)))
            continue
        m = INS.match(line)
        if m:
            ops = re.split(r'\s+(?://|;)', m.group(3))[0].strip()
            # Mach-O 대상은 Apple 문법으로 찍힌다 (`aese.16b v0, v1`, `movi.2d v0, #0`) → 접미사 제거.
            mn = APPLE_SFX.sub('', m.group(2))
            cur.ins.append(Ins(int(m.group(1), 16), mn, ops))
    return fns


# --------------------------------------------------------------------------- 공통 도구
fail = 0


def bad(msg):
    global fail
    fail = 1
    print('FAIL: ' + msg)


def good(msg):
    print('[OK] ' + msg)


def find(fns, pattern):
    rx = re.compile(pattern)
    for name, f in fns.items():
        if rx.search(name):
            return f
    return None


def find_all(fns, pattern):
    rx = re.compile(pattern)
    return [f for name, f in fns.items() if rx.search(name)]


def ident_in(target, ident):
    """재배치 대상(전역 = demangle 된 경로, 지역 = mangled 섹션/심볼 이름)에 식별자가 있는가."""
    if '%d%s' % (len(ident), ident) in target:      # v0 mangling: <길이><이름>
        return True
    return re.search(r'(?<![A-Za-z0-9])' + re.escape(ident) + r'(?![A-Za-z0-9_])', target) is not None


def calls(ins, *idents):
    """ins 가 idents 를 모두 포함하는 대상으로의 bl / 꼬리호출 b 인가."""
    if ins.mn not in ('bl', 'b'):
        return False
    for _, tgt in ins.rel:
        if all(ident_in(tgt, i) for i in idents):
            return True
    return False


def resolve(fns, ins):
    """호출 대상의 본문 (이 덤프에 있으면). ELF 만 정확하다 — Mach-O 재배치는 mangled 이름이다."""
    for _, tgt in ins.rel:
        t = LLVM_SFX.sub('', re.sub(r'[-+]0x[0-9a-f]+$', '', tgt.strip()))
        if t in fns:
            return fns[t]
        if SECT + t in fns:
            return fns[SECT + t]
    return None


def uniq(fns):
    """(이름, Fn) — 별칭·섹션 키로 중복 등록된 본문은 한 번만."""
    seen = set()
    for name, f in fns.items():
        if name.startswith(SECT) or id(f) in seen:
            continue
        seen.add(id(f))
        yield name, f


def is_call(ins):
    return ins.mn == 'bl'


def is_tail(ins):
    return ins.mn == 'b' and bool(ins.rel)


COND = re.compile(r'^(b\.[a-z]+|cbz|cbnz|tbz|tbnz)$')


def cond_branches(f):
    return [n for n, i in enumerate(f.ins) if COND.match(i.mn)]


def branch_target(ins):
    m = re.search(r'0x([0-9a-f]+) <', ins.ops)
    return int(m.group(1), 16) if m else None


def regnum(tok):
    tok = tok.strip()
    m = re.match(r'^[xw]([0-9]+)$', tok)
    if m:
        return int(m.group(1))
    return {'sp': 'sp', 'wsp': 'sp', 'xzr': 'zr', 'wzr': 'zr'}.get(tok)


def split_ops(ops):
    out, depth, cur = [], 0, ''
    for ch in ops:
        if ch in '[{':
            depth += 1
        elif ch in ']}':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


NO_DEST = re.compile(r'^(str|strb|strh|stur|sturb|sturh|stp|cmp|cmn|tst|ccmp|ccmn|b|bl|br|blr|ret|nop|prfm|'
                     r'b\.[a-z]+|cbz|cbnz|tbz|tbnz)$')


def gpr_defs(ins):
    """이 명령이 쓰는 범용 레지스터 번호 집합 (기억장치 writeback 포함)."""
    out = set()
    ops = split_ops(ins.ops)
    if not NO_DEST.match(ins.mn) and ops:
        n = 2 if ins.mn in ('ldp', 'ldpsw') else 1
        for t in ops[:n]:
            r = regnum(t)
            if isinstance(r, int):
                out.add(r)
    m = re.search(r'\[(x[0-9]+)[^\]]*\]!', ins.ops) or re.search(r'\[(x[0-9]+)\],', ins.ops)
    if m:
        out.add(regnum(m.group(1)))
    if ins.mn == 'bl':
        out.update(range(0, 19))
        out.add(30)
    return out


def nearest_def(f, r, n):
    """명령 n 앞에서 (주소 순) 레지스터 r 을 마지막으로 쓰는 명령 번호. 없으면 None."""
    for k in range(n - 1, -1, -1):
        if r in gpr_defs(f.ins[k]):
            return k
    return None


def public_at(f, r, n, allow_args=False, depth=0):
    """명령 n 시점의 레지스터 r 이 공개 값인가 — 상수, 스택 주소, 공개 레지스터 ± 상수.

    공개 = 루프 계수기 / 스택 주소. 메모리에서 읽은 값·연산 결과는 공개로 치지 않는다.
    정의가 없는 레지스터(= 들어오는 인자)는 allow_args 일 때만 공개 (길이·라운드 수).
    도달 정의는 주소 순 근사다 (루프의 초기값 정의가 증가 명령보다 앞에 놓인다고 가정)."""
    if r in ('sp', 'zr', 29):
        return True
    if not isinstance(r, int) or depth > 12:
        return False
    k = nearest_def(f, r, n)
    if k is None:
        return allow_args
    i = f.ins[k]
    ops = split_ops(i.ops)
    if i.mn in ('mov', 'movz', 'movn') and len(ops) == 2:
        return ops[1].startswith('#') or public_at(f, regnum(ops[1]), k, allow_args, depth + 1)
    if i.mn in ('add', 'sub', 'adds', 'subs') and len(ops) >= 3 and regnum(ops[0]) == r:
        if not public_at(f, regnum(ops[1]), k, allow_args, depth + 1):
            return False
        return ops[2].startswith('#') or (allow_args and public_at(f, regnum(ops[2]), k, allow_args, depth + 1))
    return False


FLAGSET = re.compile(r'^(cmp|cmn|tst|subs|adds|ands|ccmp|ccmn|negs|bics)$')
CC = re.compile(r'^(eq|ne|hs|lo|hi|ls|ge|lt|gt|le|mi|pl|cs|cc|vs|vc)$')


def branch_is_public(f, n):
    """조건 분기 f.ins[n] 의 조건이 공개 값(계수기/상수)에만 달려 있는가."""
    i = f.ins[n]
    regs, at = [], n
    if i.mn in ('cbz', 'cbnz', 'tbz', 'tbnz'):
        regs = [regnum(split_ops(i.ops)[0])]
    else:
        at = None
        for k in range(n - 1, max(-1, n - 40), -1):
            p = f.ins[k]
            if p.mn == 'bl':
                return False
            if FLAGSET.match(p.mn):
                ops = split_ops(p.ops)
                srcs = ops if p.mn in ('cmp', 'cmn', 'tst', 'ccmp', 'ccmn') else ops[1:]
                for t in srcs:
                    if t.startswith('#') or CC.match(t) or t.startswith('lsl'):
                        continue
                    regs.append(regnum(t))
                at = k
                break
        if at is None:
            return False
    if not all(public_at(f, r, at if at == n else at) for r in regs):
        return False
    # 역방향 분기(루프): 본문 안의 그 레지스터 정의도 전부 공개 형태여야 한다.
    t = f.index(branch_target(i)) if branch_target(i) is not None else None
    if t is not None and t < n:
        for k in range(t, n):
            for r in regs:
                if isinstance(r, int) and r in gpr_defs(f.ins[k]) and not public_at(f, r, k + 1):
                    return False
    return True


LOAD = re.compile(r'^(ldr|ldrb|ldrh|ldrsb|ldrsh|ldrsw|ldur|ldurb|ldurh|ldursb|ldursh|ldursw|ldp|ldpsw)$')
STORE = re.compile(r'^(str|strb|strh|stur|sturb|sturh|stp)$')


def mem_operand(ins):
    m = re.search(r'\[([^\]]*)\]', ins.ops)
    return [t.strip() for t in m.group(1).split(',')] if m else None


def indexed_loads(f):
    """레지스터 색인 주소(`[xA, xB(, lsl #n)]`)로 읽는 명령 중 색인이 공개가 아닌 것."""
    out = []
    for n, i in enumerate(f.ins):
        if not LOAD.match(i.mn):
            continue
        mo = mem_operand(i)
        if mo and len(mo) >= 2 and re.match(r'^[xw][0-9]+$', mo[1]):
            if not public_at(f, regnum(mo[1]), n):
                out.append(i)
    return out


def imm(tok):
    m = re.match(r'^#(-?)0x([0-9a-f]+)$', tok) or re.match(r'^#(-?)([0-9]+)$', tok)
    if not m:
        return None
    v = int(m.group(2), 16 if '0x' in tok else 10)
    return -v if m.group(1) else v


def op_imm(ops, k):
    """k 번째 피연산자의 즉치값 (`#0x1, lsl #12` 형태 포함)."""
    if k >= len(ops):
        return None
    v = imm(ops[k])
    if v is None:
        return None
    if k + 1 < len(ops):
        m = re.match(r'^lsl #(?:0x)?([0-9a-f]+)$', ops[k + 1])
        if m:
            v <<= int(m.group(1), 16 if 'x' in ops[k + 1] else 10)
    return v


def addr_of(f, n, r, depth=0):
    """명령 n 시점의 레지스터 r 이 담은 주소 — ('sp'|'x29', 오프셋) 또는 ('other', None)."""
    if r == 'sp':
        return ('sp', 0)
    if r == 29:
        return ('x29', 0)
    if not isinstance(r, int) or depth > 8:
        return ('other', None)
    k = nearest_def(f, r, n)
    if k is None:
        return ('arg', None)
    i = f.ins[k]
    o = split_ops(i.ops)
    if i.mn == 'mov' and len(o) == 2 and not o[1].startswith('#'):
        return addr_of(f, k, regnum(o[1]), depth + 1)
    if i.mn in ('add', 'sub', 'orr') and len(o) >= 3 and regnum(o[0]) == r and op_imm(o, 2) is not None:
        base = addr_of(f, k, regnum(o[1]), depth + 1)
        if base[0] in ('sp', 'x29'):
            # `orr x, base, #7` (정렬된 주소의 하위 비트 채움) 도 같은 스택 영역 안이다 — 오프셋은 근사.
            return (base[0], base[1] + (-op_imm(o, 2) if i.mn == 'sub' else op_imm(o, 2)))
    return ('other', None)


def stack_base(f, n, tok):
    """주소 base 토큰이 이 함수의 스택(sp / x29 / 거기서 만든 주소)을 가리키는가 — 명령 n 시점."""
    return addr_of(f, n, regnum(tok) if tok != 'x29' else 29)[0] in ('sp', 'x29')


def store_info(f, n, zero_v):
    """f.ins[n] 이 저장 명령이면 (base 토큰, 바이트 수, 값이 0 인가) — 아니면 None."""
    i = f.ins[n]
    if not STORE.match(i.mn):
        return None
    ops = split_ops(i.ops)
    mo = mem_operand(i)
    if not mo:
        return None
    srcs = ops[:2] if i.mn == 'stp' else ops[:1]
    size, zero = 0, True
    for s in srcs:
        if i.mn in ('strb', 'sturb'):
            w = 1
        elif i.mn in ('strh', 'sturh'):
            w = 2
        else:
            w = {'w': 4, 'x': 8, 'q': 16, 'd': 8, 's': 4, 'h': 2, 'b': 1}.get(s[0], 8)
        size += w
        if s in ('wzr', 'xzr'):
            continue
        m = re.match(r'^[qdshb]([0-9]+)$', s)
        if m and zero_v.get(int(m.group(1))):
            continue
        zero = False
    return mo[0], size, zero


def zero_vec_state(f):
    """명령 번호 → {v 레지스터 번호: 0 으로 알려짐}. 주소 순 근사 (분기 병합은 따지지 않는다)."""
    states, cur = [], {}
    for i in f.ins:
        states.append(dict(cur))
        ops = split_ops(i.ops)
        if i.mn == 'bl':
            cur = {}
            continue
        if NO_DEST.match(i.mn) or not ops:
            continue
        m = re.match(r'^[vqdshb]([0-9]+)(\..*)?$', ops[0])
        if not m:
            continue
        v = int(m.group(1))
        cur[v] = (i.mn == 'movi' and re.search(r'#0+$|#0x0+$', i.ops) is not None)
        if i.mn == 'ldp' and len(ops) > 1:
            m2 = re.match(r'^[qds]([0-9]+)$', ops[1])
            if m2:
                cur[int(m2.group(1))] = False
    return states


def zero_loop(f, n):
    """0 저장 f.ins[n] 이 역방향 조건 분기 루프 안에 있으면 (back-edge 명령 번호, 바이트 수 또는 None)."""
    for k in range(n + 1, min(len(f.ins), n + 12)):
        if not COND.match(f.ins[k].mn):
            continue
        t = f.index(branch_target(f.ins[k])) if branch_target(f.ins[k]) is not None else None
        if t is None or t > n:
            continue
        mo = mem_operand(f.ins[n])
        scale = 1
        if mo and len(mo) >= 3:
            m = re.match(r'^lsl #(?:0x)?([0-9a-f]+)$', mo[2])
            scale = 1 << int(m.group(1), 16) if m else 1
        for j in range(t, k):
            o = split_ops(f.ins[j].ops)
            if f.ins[j].mn == 'cmp' and len(o) >= 2 and op_imm(o, 1) is not None:
                return k, op_imm(o, 1) * scale
            # 감소 계수기: `mov w9, #N` … `subs x9, x9, #step` — N 이 바이트 수.
            if f.ins[j].mn == 'subs' and len(o) == 3 and o[0] == o[1] and op_imm(o, 2):
                d = nearest_def(f, regnum(o[0]), t)
                if d is not None and f.ins[d].mn == 'mov' and imm(split_ops(f.ins[d].ops)[1]) is not None:
                    return k, imm(split_ops(f.ins[d].ops)[1])
        return k, None
    return None, None


def zero_bytes(f, lo, hi, stack_only=True, byte_only=False):
    """[lo, hi) 구간의 0 저장 바이트 수. 루프 안의 저장은 `cmp idx, #상한` 이 보이면 그 상한,
    아니면 한 바퀴분만 센다 (하한)."""
    zs = zero_vec_state(f)
    total = 0
    loops = {}      # back-edge → [루프 안 저장 크기 합, 바이트 상한]
    for n in range(max(lo, 0), min(hi, len(f.ins))):
        si = store_info(f, n, zs[n])
        if not si or not si[2]:
            continue
        if byte_only and f.ins[n].mn not in ('strb', 'sturb'):
            continue
        if stack_only and not stack_base(f, n, si[0]):
            continue
        lp, bound = zero_loop(f, n)
        if lp is None:
            total += si[1]
        else:
            e = loops.setdefault(lp, [0, 0])
            e[0] += si[1]
            e[1] = max(e[1], bound or 0)
    return total + sum(max(a, b) for a, b in loops.values())


def first_ret_after(f, lo):
    for n in range(lo, len(f.ins)):
        if f.ins[n].mn == 'ret':
            return n
    return len(f.ins)


def first_call(f, *idents, start=0):
    for n in range(start, len(f.ins)):
        if calls(f.ins[n], *idents):
            return n
    return None


def last_call(f, *idents):
    r = None
    for n in range(len(f.ins)):
        if calls(f.ins[n], *idents):
            r = n
    return r


NORET = re.compile(r'_Unwind_Resume|panic|slice_index|_fail\b|unwrap_failed|expect_failed|handle_alloc_error|'
                   r'handle_error|abort|capacity_overflow')


def reaches_ret(f, start):
    """명령 start 부터 정상 반환(`ret` 또는 noreturn 이 아닌 꼬리호출)에 도달할 수 있는가."""
    seen, work = set(), [start]
    while work:
        c = work.pop()
        while 0 <= c < len(f.ins) and c not in seen:
            seen.add(c)
            i = f.ins[c]
            if i.mn == 'ret':
                return True
            if i.mn in ('brk', 'udf', 'br'):
                break
            if i.mn == 'bl':
                if any(NORET.search(t) for _, t in i.rel):
                    break
                c += 1
                continue
            if i.mn == 'b':
                if i.rel:
                    if any(NORET.search(t) for _, t in i.rel):
                        break
                    return True
                t = f.index(branch_target(i))
                if t is None:
                    break
                c = t
                continue
            if COND.match(i.mn):
                t = f.index(branch_target(i))
                if t is not None and t not in seen:
                    work.append(t)
            c += 1
    return False


def frame_size(f):
    """스택 프레임 바이트 수의 상한 근사.

    프롤로그: 모든 `sub sp, sp, #n` + pre-index 저장 (`[sp, #-n]!`) + probe 루프 목표
    (`sub xN, sp, #n`) 의 합. 에필로그: 각 `ret`/꼬리호출 직전 `add sp, sp, #n` + post-index
    적재의 합. 둘 중 큰 값."""
    pro = 0
    for n, i in enumerate(f.ins):
        ops = split_ops(i.ops)
        if i.mn == 'sub' and len(ops) >= 3 and ops[0] == 'sp' and ops[1] == 'sp':
            # probe 루프 (`sub sp, sp, #0x1000; cmp sp, x9; …; b.ne`) 의 감산은 목표 주소
            # (`sub x9, sp, #n`) 에 이미 들어 있다 — 두 번 세지 않는다.
            if any(x.mn == 'cmp' and x.ops.startswith('sp,') for x in f.ins[n + 1:n + 3]):
                continue
            pro += op_imm(ops, 2) or 0
        elif i.mn == 'sub' and len(ops) >= 3 and ops[1] == 'sp' and ops[0] != 'sp' and regnum(ops[0]) in (9, 16, 17):
            pro += op_imm(ops, 2) or 0
        m = re.search(r'\[sp, #-(0x[0-9a-f]+|[0-9]+)\]!', i.ops)
        if m:
            pro += int(m.group(1), 0)
    epi = 0
    for n, i in enumerate(f.ins):
        if i.mn != 'ret' and not is_tail(i):
            continue
        s = 0
        for k in range(n - 1, max(-1, n - 24), -1):
            p = f.ins[k]
            ops = split_ops(p.ops)
            if p.mn == 'add' and len(ops) >= 3 and ops[0] == 'sp' and ops[1] == 'sp':
                s += op_imm(ops, 2) or 0
                continue
            m = re.search(r'\[sp\], #(0x[0-9a-f]+|[0-9]+)', p.ops)
            if m:
                s += int(m.group(1), 0)
                continue
            if p.mn in ('ldp', 'ldr', 'mov', 'autiasp', 'ldur'):
                continue
            break
        epi = max(epi, s)
    return max(pro, epi)


def frame_sum(fns, include, exclude=None):
    inc = re.compile(include)
    exc = re.compile(exclude) if exclude else None
    total, n = 0, 0
    for name, f in uniq(fns):
        if inc.search(name) and not (exc and exc.search(name)):
            total += frame_size(f)
            n += 1
    return total, n


# --------------------------------------------------------------------------- (1) 상수시간
def check_branches(fns, label, pattern, allowed, why):
    """공개 값(계수기)이 아닌 것에 달린 조건 분기 ≤ allowed."""
    f = find(fns, pattern)
    if f is None:
        bad('%s 심볼을 찾지 못함 — 검사 불가 (심볼명 변경/인라인?)' % label)
        return None
    brs = cond_branches(f)
    data = [n for n in brs if not branch_is_public(f, n)]
    if len(data) > allowed:
        bad('%s: 계수기 밖 조건 분기 %d 개 (허용 %d — %s) / 전체 %d 개' % (label, len(data), allowed, why, len(brs)))
        for n in data:
            print('        ' + str(f.ins[n]))
    else:
        good('%s: 조건 분기 %d 개 중 계수기 밖 %d 개 (허용 %d — %s)' % (label, len(brs), len(data), allowed, why))
    return f


def check_no_secret_index(fns, label, pattern, allowed=0, why=''):
    f = find(fns, pattern)
    if f is None:
        bad('%s 심볼을 찾지 못함 — 색인 적재 검사 불가' % label)
        return
    il = indexed_loads(f)
    if len(il) > allowed:
        bad('%s: 공개 계수기가 아닌 레지스터로 색인한 적재 %d 개 (허용 %d) — 비밀 색인 표 조회 의심' % (label, len(il), allowed))
        for i in il:
            print('        ' + str(i))
    else:
        good('%s: 비공개 레지스터 색인 적재 %d 개 (허용 %d%s)' % (label, len(il), allowed, (' — ' + why) if why else ''))


def ct_checks(fns):
    print('== (1) 상수시간: 분기 · 비밀 색인 ==')
    P = r'core::ecdsa::p256::'
    # 양성 대조 — 분기 매처가 실제로 조건 분기를 찾는지. 둘 다 루프가 있으므로 0 이면 매처 고장.
    for label, pat in (('scalar_mul_body', P + r'scalar_mul::scalar_mul_body$'), ('scalar::sc_pow', P + r'scalar::sc_pow$')):
        f = find(fns, pat)
        if f is None:
            bad('%s 심볼을 찾지 못함 — 양성 대조 불가' % label)
        elif not cond_branches(f):
            bad('%s 에서 조건 분기 0 개 — 분기 매처가 동작하지 않는다' % label)
        else:
            good('양성 대조: %s 조건 분기 %d 개' % (label, len(cond_branches(f))))

    # scalar_mul_body: 실측 3 개 = 16-항목 스캔 back-edge (cmp x8,#0x10), 윈도우당 4 회 doubling
    # back-edge, 리ム 계수기 cbnz. 전부 계수기 → 계수기 밖 0 개.
    f = check_branches(fns, 'scalar_mul_body', P + r'scalar_mul::scalar_mul_body$', 0, '루프 제어만')
    if f is not None:
        if not any(i.mn == 'cmp' and re.search(r', #0x10$', i.ops) for i in f.ins):
            bad('scalar_mul_body: 16-항목 스캔 루프(cmp …, #0x10)를 찾지 못함 — ct_table_select 가 분리/펼쳐짐, 가드 갱신 필요')
        else:
            good('scalar_mul_body: 16-항목 전수 스캔 루프 존재 (cmp …, #0x10)')
    # 색인 적재 1 개 = 스칼라 limb `ldr x, [k, limb, lsl #3]` (limb = 공개 계수기) → 비공개 색인 0.
    check_no_secret_index(fns, 'scalar_mul_body', P + r'scalar_mul::scalar_mul_body$')

    for label, pat in (('JacPoint::double', P + r'point::JacPoint>::double$'), ('JacPoint::add', P + r'point::JacPoint>::add$'),
                       ('scalar::sc_add', P + r'scalar::sc_add$'), ('scalar::sc_mul', P + r'scalar::sc_mul$'),
                       ('field::fe_mul', P + r'field::fe_mul$'),
                       ('scalar::sc_from_bytes_be_reduce', P + r'scalar::sc_from_bytes_be_reduce$')):
        # 실측 전부 0 개 (x86-64 의 sc_mul 은 Barrett 루프 1 개 — aarch64 에서는 펼쳐진다).
        check_branches(fns, label, pat, 0, '마스크 감산은 csel/and 로만')
        check_no_secret_index(fns, label, pat)
    # sign_inner: 공개 판정 4 개 — generate_k 의 Result 태그, r==0, s==0, sign-then-verify 결과.
    check_branches(fns, 'ecdsa::sign_inner', r'EcdsaP256KeyPair>::sign_inner$', 4, 'Result 태그·r==0·s==0·verify')
    check_branches(fns, 'ecdsa::sign_deterministic (래퍼)', r'EcdsaP256KeyPair>::sign_deterministic$', 0, '래퍼')

    # GHASH 곱: 128 회 루프 back-edge 1 개 (계수기) — 계수기 밖 0. 메모리 접근·표 주소 없음.
    f = check_branches(fns, 'aes::gf128_mul_u128', r'core::aes::gf128_mul_u128$', 0, '128 라운드 계수기만')
    if f is not None:
        mem = [i for i in f.ins if '[' in i.ops or i.mn in ('adrp', 'adr', 'bl')]
        if mem:
            bad('aes::gf128_mul_u128: 메모리 접근/표 주소/호출 %d 개 — 표 기반 곱으로 바뀌었는지 확인' % len(mem))
        else:
            good('aes::gf128_mul_u128: 메모리 접근·표 주소·호출 0 개 (레지스터만)')

    # PKCS#7 unpad: 실측 4 개 = 길이 검사 3 (len==0, len%16!=0, 컴파일러의 len<16 경계 검사 → panic)
    # + black_box 로 합친 최종 유효성 1. x86-64 는 3 (경계 검사가 접힌다). 길이는 공개.
    f = check_branches(fns, 'aes::pkcs7_unpad_constant_time', r'core::aes::pkcs7_unpad_constant_time$', 4, '길이 3 + 최종 1')
    if f is not None:
        brs = cond_branches(f)
        loads = [n for n, i in enumerate(f.ins) if LOAD.match(i.mn)]
        last = brs[-1] if brs else None
        ok = bool(brs) and bool(loads) and all(n < loads[0] for n in brs[:-1])
        barrier = False
        if last is not None and f.ins[last].mn in ('cbz', 'cbnz'):
            r = regnum(split_ops(f.ins[last].ops)[0])
            for k in range(last - 1, max(-1, last - 4), -1):
                p = f.ins[k]
                if p.mn in ('ldrb', 'ldurb') and regnum(split_ops(p.ops)[0]) == r and mem_operand(p)[0] in ('sp', 'x29'):
                    barrier = True
        if not ok:
            bad('aes::pkcs7_unpad_constant_time: 데이터 적재 이후에 최종 판정 말고도 조건 분기가 있다 — 실패 원인별 분기')
        elif not barrier:
            bad('aes::pkcs7_unpad_constant_time: 최종 분기가 black_box 스택 재적재(ldrb w, [sp|x29, …])에 달려 있지 않다')
        else:
            good('aes::pkcs7_unpad_constant_time: 패딩 데이터 적재 이후 분기는 black_box 재적재에 대한 1 개뿐')
    # 색인 적재 1 개 허용: `ldrb w, [buf, len-16]` — 색인이 공개 길이에서만 나온다.
    check_no_secret_index(fns, 'aes::pkcs7_unpad_constant_time', r'core::aes::pkcs7_unpad_constant_time$', 1, 'len-16 = 공개 길이')

    # AES 키 스케줄 SubWord: 불 회로. 분기 0, 표 주소(adrp)/호출 0, 색인 적재 0.
    # 스택 접근은 black_box 의 64 비트 포인터 슬롯뿐이어야 한다 (w 레지스터 spill 금지).
    f = check_branches(fns, 'aes::sub_word_ct', r'core::aes::sub_word_ct$', 0, '불 회로')
    if f is not None:
        tab = [i for i in f.ins if i.mn in ('adrp', 'adr', 'bl', 'blr')]
        spill = []
        for i in f.ins:
            mo = mem_operand(i)
            if mo and mo[0] in ('sp', 'x29'):
                regs = split_ops(i.ops)[:2 if i.mn in ('stp', 'ldp') else 1]
                if not (i.mn in ('str', 'ldr', 'stur', 'ldur') and all(re.match(r'^x[0-9]+$', r) for r in regs)):
                    spill.append(i)
        idx = [i for i in f.ins if (LOAD.match(i.mn) or STORE.match(i.mn)) and mem_operand(i) and len(mem_operand(i)) >= 2
               and re.match(r'^[xw][0-9]+$', mem_operand(i)[1])]
        if tab:
            bad('aes::sub_word_ct: 표 주소/호출 %d 개 — 표 조회로 되돌아갔는지 확인' % len(tab))
        elif idx:
            bad('aes::sub_word_ct: 레지스터 색인 메모리 접근 %d 개' % len(idx))
        elif spill:
            bad('aes::sub_word_ct: 스택 spill %d 개 — 키 의존 중간값이 소거되지 않는 스택에 남는다' % len(spill))
            for i in spill:
                print('        ' + str(i))
        else:
            good('aes::sub_word_ct: 표 주소·호출 0, 색인 접근 0, 스택에는 64 비트 포인터 슬롯만')

    # ARMv8 AES 라운드 함수: aese/aesmc (암호화), aesd/aesimc (복호). 표 주소 없음. 분기는 라운드
    # 계수기 1 개. 색인 적재의 색인은 라운드 수(공개 인자)에서 나온다 → 주소가 키·데이터와 무관.
    for label, pat, need in (('aes::encrypt_arm', r'core::aes::encrypt_arm$', ('aese', 'aesmc')),
                             ('aes::decrypt_arm', r'core::aes::decrypt_arm$', ('aesd', 'aesimc'))):
        f = find(fns, pat)
        if f is None:
            # 대상이 `+aes` 를 기본으로 켜면 (aarch64-apple-darwin) 라운드 함수가 호출자에 인라인된다.
            # 그때는 명령의 존재만 확인한다 — 표 주소 검사는 호출자 본문에 대해 의미가 없다.
            users = [g for _, g in uniq(fns) if all(any(i.mn == m for i in g.ins) for m in need)]
            if users:
                good('%s: 독립 심볼 없음 (인라인됨) — %s 를 쓰는 함수 %d 개. 표 주소 검사는 생략 (약한 검사)' % (
                    label, '/'.join(need), len(users)))
            else:
                bad('%s 심볼도 %s 명령도 찾지 못함 — ARMv8 AES 백엔드 검사 불가' % (label, '/'.join(need)))
            continue
        mns = [i.mn for i in f.ins]
        tab = [i for i in f.ins if i.mn in ('adrp', 'adr', 'bl', 'blr')]
        # 색인 레지스터는 인자(라운드 수) ± 상수에서만 나와야 한다 (메모리에서 읽은 값 금지).
        idx_bad = []
        for n, i in enumerate(f.ins):
            mo = mem_operand(i)
            if LOAD.match(i.mn) and mo and len(mo) >= 2 and re.match(r'^[xw][0-9]+$', mo[1]):
                if not public_at(f, regnum(mo[1]), n, allow_args=True):
                    idx_bad.append(i)
        if not all(m in mns for m in need):
            bad('%s: %s 명령이 없다 — HW 라운드가 다른 구현으로 바뀜' % (label, '/'.join(need)))
        elif tab:
            bad('%s: 표 주소/호출 %d 개' % (label, len(tab)))
        elif idx_bad:
            bad('%s: 인자·상수 밖의 값으로 색인한 적재 %d 개' % (label, len(idx_bad)))
        elif len(cond_branches(f)) > 1:
            bad('%s: 조건 분기 %d 개 (허용 1: 라운드 계수기)' % (label, len(cond_branches(f))))
        else:
            good('%s: %s 사용, 표 주소·호출 0, 분기 %d 개 (라운드 계수기)' % (label, '/'.join(need), len(cond_branches(f))))


# --------------------------------------------------------------------------- (2) 죽은 스택 소거
def scrub_len(f):
    """scrub_dead_stack 의 memset/bzero 길이 (없으면 None)."""
    for n, i in enumerate(f.ins):
        if not is_call(i):
            continue
        if calls(i, 'memset'):
            reg = 2
        elif calls(i, 'bzero'):
            reg = 1
        else:
            continue
        for k in range(n - 1, max(-1, n - 8), -1):
            o = split_ops(f.ins[k].ops)
            if f.ins[k].mn == 'mov' and regnum(o[0]) == reg and len(o) == 2 and imm(o[1]) is not None:
                return imm(o[1])
    return None


def check_scrub_call(fns, label, pattern):
    f = find(fns, pattern)
    if f is None:
        bad('%s 심볼을 찾지 못함 — 스택 소거 호출 검사 불가' % label)
        return
    for n, i in enumerate(f.ins):
        if calls(i, 'scrub_dead_stack') and (is_tail(i) or reaches_ret(f, n + 1)):
            good('%s 가 반환 전에 scrub_dead_stack 호출 (%s)' % (label, '꼬리호출' if is_tail(i) else 'bl → ret'))
            return
    bad('%s 에 반환 경로 위의 scrub_dead_stack 호출이 없음' % label)


def check_wrapper(fns, label, wrapper_pat, inner_pat, inner_idents, scrub_mod):
    """래퍼: inner 호출 → scrub_dead_stack → 반환. 래퍼 프레임에는 프레임 레코드(x29/x30)뿐."""
    w = find(fns, wrapper_pat)
    if w is None:
        bad('%s: 래퍼 심볼을 찾지 못함 — 스택 소거 검사 불가' % label)
        return
    if find(fns, inner_pat) is None:
        bad('%s: 본문 심볼 %s 을 찾지 못함 (인라인됨?) — 소거가 그 프레임을 덮지 못한다' % (label, inner_idents[-1]))
        return
    ci = first_call(w, *inner_idents)
    cs = first_call(w, scrub_mod, 'scrub_dead_stack')
    if ci is None or cs is None or not ci < cs:
        bad('%s: %s → scrub_dead_stack 순서의 호출이 없음' % (label, inner_idents[-1]))
        return
    if not (is_tail(w.ins[cs]) or reaches_ret(w, cs + 1)):
        bad('%s: scrub_dead_stack 호출 뒤 반환에 도달하지 못함' % label)
        return
    ncalls = sum(1 for i in w.ins if is_call(i) or is_tail(i))
    # AArch64 는 bl 때문에 x30 을 저장해야 한다 → 16 byte 프레임 레코드는 허용 (공개 값: 복귀 주소,
    # 프레임 포인터). 그 밖의 스택 접근·벡터 레지스터·memcpy 는 반환값이 래퍼 프레임을 거친다는 뜻.
    extra = []
    for i in w.ins:
        if re.match(r'^(stp|ldp)$', i.mn) and re.match(r'^x29, x30, \[sp(, #-0x10\]!|\], #0x10)$', i.ops):
            continue
        if i.mn == 'mov' and i.ops == 'x29, sp':
            continue
        if 'sp' in re.split(r'[\s,\[\]]+', i.ops) or re.search(r'\b[vqd][0-9]+\b', i.ops) or calls(i, 'memcpy'):
            extra.append(i)
    if extra or ncalls != 2:
        bad('%s: 래퍼가 프레임 레코드 밖의 스택/벡터 레지스터/memcpy 를 쓴다 (호출 %d 개) — 반환값 사본 의심' % (label, ncalls))
        for i in extra:
            print('        ' + str(i))
        return
    good('%s: %s → scrub_dead_stack(%s) → 반환, 래퍼 스택은 프레임 레코드 16 byte 뿐' % (
        label, inner_idents[-1], '꼬리호출' if is_tail(w.ins[cs]) else 'bl'))


def scrub_checks(fns, scrub_bytes_src):
    print('== (2) 죽은 스택 소거: scrub_dead_stack ==')
    P = r'core::ecdsa::p256::'
    s = find(fns, r'core::ecdsa::p256::scrub_dead_stack$')
    L = None
    if s is None:
        bad('p256::scrub_dead_stack 심볼을 찾지 못함 — 소거가 없거나 인라인되었다')
    else:
        L = scrub_len(s)
        vol = any(STORE.match(i.mn) and split_ops(i.ops)[0] == 'xzr' and mem_operand(i) and mem_operand(i)[0] != 'sp'
                  for i in s.ins)
        if L is None or L < 4096:
            bad('p256::scrub_dead_stack: memset/bzero 길이를 읽지 못함 (%s) — disassembly 확인' % L)
            L = None
        elif not vol:
            bad('p256::scrub_dead_stack: 휘발성 0 저장 루프(str xzr, [buf, i])가 없다')
        else:
            good('p256::scrub_dead_stack: 0x%x byte memset + 휘발성 0 저장 루프' % L)
    for label, pat in (('ecdsa::sign_deterministic', r'EcdsaP256KeyPair>::sign_deterministic$'),
                       ('ecdsa::from_private_be', r'EcdsaP256KeyPair>::from_private_be$'),
                       ('JacPoint::to_affine', P + r'point::JacPoint>::to_affine$'),
                       ('scalar_mul', P + r'scalar_mul::scalar_mul$'),
                       ('scalar::sc_inv', P + r'scalar::sc_inv$'),
                       ('rfc6979::generate_k', r'rfc6979::generate_k_p256_sha256$')):
        check_scrub_call(fns, label, pat)

    E256, E224, ENG = r'core::ecdh::EcdhP256', r'core::ecdh_p224::EcdhP224', r'^<crypto_module::CryptoEngine>::'
    W = [
        ('ecdh P-256 from_be_bytes', E256 + r'PrivateKey>::from_be_bytes$', E256 + r'PrivateKey>::from_be_bytes_inner$', ('EcdhP256PrivateKey', 'from_be_bytes_inner')),
        ('ecdh P-256 public_key', E256 + r'PrivateKey>::public_key$', E256 + r'PrivateKey>::public_key_inner$', ('EcdhP256PrivateKey', 'public_key_inner')),
        ('ecdh P-256 generate_with_drbg', E256 + r'PrivateKey>::generate_with_drbg$', E256 + r'PrivateKey>::generate_inner$', ('EcdhP256PrivateKey', 'generate_inner')),
        ('ecdh P-256 key_agreement', E256 + r'>::key_agreement$', E256 + r'>::key_agreement_inner$', ('EcdhP256', 'key_agreement_inner')),
        ('ecdh P-224 from_be_bytes', E224 + r'PrivateKey>::from_be_bytes$', E224 + r'PrivateKey>::from_be_bytes_inner$', ('EcdhP224PrivateKey', 'from_be_bytes_inner')),
        ('ecdh P-224 public_key', E224 + r'PrivateKey>::public_key$', E224 + r'PrivateKey>::public_key_inner$', ('EcdhP224PrivateKey', 'public_key_inner')),
        ('ecdh P-224 generate_with_drbg', E224 + r'PrivateKey>::generate_with_drbg$', E224 + r'PrivateKey>::generate_inner$', ('EcdhP224PrivateKey', 'generate_inner')),
        ('ecdh P-224 key_agreement', E224 + r'>::key_agreement$', E224 + r'>::key_agreement_inner$', ('EcdhP224', 'key_agreement_inner')),
        ('Engine ecdh_p256_keygen', ENG + r'ecdh_p256_keygen$', ENG + r'ecdh_p256_keygen::keygen_inner$', ('ecdh_p256_keygen', 'keygen_inner')),
        ('Engine ecdh_p224_keygen', ENG + r'ecdh_p224_keygen$', ENG + r'ecdh_p224_keygen::keygen_inner$', ('ecdh_p224_keygen', 'keygen_inner')),
        ('Engine ecdsa_p256_sign', ENG + r'ecdsa_p256_sign$', ENG + r'ecdsa_p256_sign::sign_inner$', ('ecdsa_p256_sign', 'sign_inner')),
    ]
    for label, wp, ip, idents in W:
        check_wrapper(fns, label, wp, ip, idents, 'p256')

    # 소거 길이 ≥ 경로에 들어가는 모든 심볼의 프레임 합 (재귀가 없으므로 어떤 호출 사슬도 이 합을
    # 넘지 못한다). 심볼 집합은 x86-64 가드와 같은 정규식. AArch64 프레임은 x86-64 와 크기가 다르다.
    if L is not None:
        b1, n1 = frame_sum(fns, r'core::ecdsa::|core::mac::(hmac_sha256|.*HmacSha256)|core::hash::(sha256|.*Sha256)', r'scrub_dead_stack')
        b2, n2 = frame_sum(fns, r'core::ecdh(_p224)?::|p224::|primeorder::|elliptic_curve::|core::ecdsa::p256::', r'scrub_dead_stack')
        for label, b, n, minsym in (('ECDSA', b1, n1, 10), ('ECDH', b2, n2, 30)):
            if n < minsym:
                bad('%s 프레임 합 계산 대상 심볼 %d 개 — 매처가 동작하지 않는다' % (label, n))
            elif L < b:
                bad('scrub_dead_stack %d byte < %s 경로 프레임 합 상한 %d byte — p256/mod.rs 의 SCRUB_WORDS 를 늘려라' % (L, label, b))
            else:
                good('소거 길이 %d byte ≥ %s 경로 프레임 합 상한 %d byte (%d 심볼)' % (L, label, b, n))

    print('== (2b) 하이브리드 KEX / ML-KEM 래퍼 ==')
    K = [
        ('hybrid responder_keygen_with_drbg', r'core::hybrid_kex::responder_keygen_with_drbg$', r'core::hybrid_kex::responder_keygen_inner$', ('hybrid_kex', 'responder_keygen_inner')),
        ('hybrid initiator_encapsulate', r'core::hybrid_kex::initiator_encapsulate$', r'core::hybrid_kex::initiator_encapsulate_inner$', ('hybrid_kex', 'initiator_encapsulate_inner')),
        ('hybrid responder_decapsulate', r'core::hybrid_kex::responder_decapsulate$', r'core::hybrid_kex::responder_decapsulate_inner$', ('hybrid_kex', 'responder_decapsulate_inner')),
        ('ml_kem768_keygen_from_seed', r'core::ml_kem::ml_kem768_keygen_from_seed$', r'core::ml_kem::keygen_from_seed_inner$', ('ml_kem', 'keygen_from_seed_inner')),
        ('ml_kem768_encap_from_message', r'core::ml_kem::ml_kem768_encap_from_message$', r'core::ml_kem::encap_from_message_inner$', ('ml_kem', 'encap_from_message_inner')),
        ('ml_kem768_decap', r'core::ml_kem::ml_kem768_decap$', r'core::ml_kem::decap_inner$', ('ml_kem', 'decap_inner')),
    ]
    for label, wp, ip, idents in K:
        check_wrapper(fns, label, wp, ip, idents, 'ml_kem')
    s = find(fns, r'core::ml_kem::scrub_dead_stack$')
    KL = None
    if s is None:
        bad('ml_kem::scrub_dead_stack 심볼 없음 (인라인됨?)')
    else:
        KL = scrub_len(s)
        if KL is None:
            bad('ml_kem::scrub_dead_stack: memset/bzero 호출 또는 길이를 찾지 못함 (소거가 제거됨?)')
        elif scrub_bytes_src is None:
            bad('ml_kem::scrub_dead_stack: src/core/ml_kem.rs 의 SCRUB_BYTES 를 전달받지 못함')
        elif KL != scrub_bytes_src:
            bad('ml_kem::scrub_dead_stack: memset 길이 0x%x ≠ SCRUB_BYTES 0x%x' % (KL, scrub_bytes_src))
        else:
            good('ml_kem::scrub_dead_stack: memset(buf, 0, 0x%x) = SCRUB_BYTES' % KL)
    # KEX 경로의 스택 깊이: 실행 측정 없이는 정확히 알 수 없다 (upstream ml-kem 의 호출 사슬).
    # 여기서는 (i) 가장 깊은 단일 프레임과 (ii) 경로 심볼 전체의 프레임 합 상한을 구해 비교한다.
    # (ii) 는 매우 보수적인 상한이다 — 넘으면 FAIL 이 아니라 수치를 보고하고, (i) 를 넘지 못하면 FAIL.
    if KL is not None:
        kex = r'core::(hybrid_kex|ml_kem|kbkdf|ecdh)::|ml_kem::|module_lattice::|sha3::|keccak::|shake::|core::ecdsa::p256::|core::mac::|core::hash::'
        deep, deep_name = 0, ''
        for name, f in uniq(fns):
            if re.search(r'core::(hybrid_kex|ml_kem)::.*_inner$', name):
                fs = frame_size(f)
                if fs > deep:
                    deep, deep_name = fs, name
        total, n = frame_sum(fns, kex, r'scrub_dead_stack')
        if not deep_name:
            bad('KEX *_inner 심볼의 프레임을 읽지 못함')
        elif KL < deep:
            bad('ml_kem::scrub_dead_stack %d byte < 가장 깊은 inner 프레임 %d byte (%s)' % (KL, deep, deep_name))
        else:
            good('KEX 소거 길이 %d byte ≥ 가장 깊은 inner 프레임 %d byte (%s)' % (KL, deep, deep_name.split('::')[-1]))
        print('[i] KEX 경로 프레임 **합** %d byte (%d 심볼) vs 소거 %d byte — %s. 합은 모든 인스턴스를 더한 값이라'
              ' 판정에 쓰지 않는다 → (2c) 의 호출 사슬 깊이를 볼 것' % (total, n, KL, '합까지 덮음' if KL >= total else '합에는 못 미침'))
    return L, KL


# --------------------------------------------------------------------------- (2c) 호출 그래프 깊이
LEAF = re.compile(r'^_?(memcpy|memset|bzero|memcmp|memmove|bcmp)$|__rust_(dealloc|alloc|alloc_zeroed|realloc|no_alloc_shim)|'
                  r'_Unwind_Resume|panic|handle_error|expect_failed|unwrap_failed|slice_index|_fail$|handle_alloc_error|'
                  r'__aarch64_(cas|ldadd|swp|ldclr|ldset)')


def call_depth(allf, fn, memo, onstack):
    """fn 에서 시작하는 호출 사슬의 프레임 합 최댓값 (정적 상한). scrub_dead_stack 은 0 으로 친다
    (그 프레임에는 0 만 있다). 반환 (바이트, 사슬, 따라가지 못한 호출 집합)."""
    k = id(fn)
    if k in memo:
        return memo[k]
    if k in onstack:
        return (float('inf'), ['<재귀>'], set())
    if 'scrub_dead_stack' in fn.name:
        return (0, [], set())
    onstack.add(k)
    fs = frame_size(fn)
    best, tail, ext = (0, []), (0, []), set()
    for i in fn.ins:
        if is_call(i) or is_tail(i):
            g = resolve(allf, i)
            if g is None:
                ext.update(t for _, t in i.rel if not LEAF.search(t))
                continue
            d = call_depth(allf, g, memo, onstack)
            ext |= d[2]
            if is_call(i) and d[0] > best[0]:
                best = d[:2]
            elif is_tail(i) and d[0] > tail[0]:
                tail = d[:2]
        elif i.mn in ('blr', 'br'):
            ext.add('<간접 호출: %s>' % fn.name.split('::')[-1])
    onstack.discard(k)
    own = (fs + best[0], ['%s(%d)' % (fn.name.split('::')[-1].rstrip('>'), fs)] + best[1])
    r = own if own[0] >= tail[0] else tail
    memo[k] = (r[0], r[1], ext)
    return memo[k]


def depth_checks(fns, deps, scrub_p256, scrub_kex):
    """소거 길이 ≥ 래퍼 아래 호출 사슬의 정적 깊이. 프레임 합 상한((2) 의 마지막 두 줄)보다
    훨씬 조인 값이다 — 모듈 rlib + 의존 crate rlib (ml-kem, sha3, keccak, p224 …) 의 호출 그래프를
    따라간다. libc/std (getrandom, 잠금, 할당) 와 간접 호출은 따라가지 못해 수만 보고한다."""
    print('== (2c) 호출 그래프 정적 깊이 vs 소거 길이 ==')
    if not any(k.startswith(SECT) for k in fns):
        print('[i] 이 대상은 재배치가 mangled 이름(Mach-O)이라 호출 그래프를 만들지 못한다 — (2) 의 프레임 합 상한만 적용')
        return
    if not deps:
        bad('의존 crate disassembly 가 없다 (--deps-dir) — 호출 그래프 깊이 검사 불가')
        return
    allf = dict(fns)
    for g in deps:
        for n, fn in g.items():
            # 같은 crate 의 rlib 이 여러 벌(다른 feature 해시)이면 프레임이 큰 쪽을 쓴다 (보수적).
            if n not in fns and (n not in allf or frame_size(fn) > frame_size(allf[n])):
                allf[n] = fn
    memo, groups = {}, (
        ('p256', scrub_p256, r'core::ecdh(_p224)?::Ecdh[^:]*>::[a-z_]+_inner$|'
                             r'^<crypto_module::CryptoEngine>::(ecdh_p2[0-9]+_keygen::keygen_inner|ecdsa_p256_sign::sign_inner)$|'
                             r'EcdsaP256KeyPair>::(sign_inner|from_private_inner)$|scalar_mul::scalar_mul_body$|'
                             r'scalar::sc_pow$|rfc6979::generate_k_inner$', 8),
        ('ml_kem', scrub_kex, r'core::(hybrid_kex|ml_kem)::[a-z_]+_inner$', 6),
    )
    for label, L, pat, minsym in groups:
        if L is None:
            bad('%s::scrub_dead_stack 길이를 모른다 — 깊이 비교 불가' % label)
            continue
        worst, n, ext = (0, [], set()), 0, set()
        for name, f in uniq(fns):
            if re.search(pat, name):
                n += 1
                d = call_depth(allf, f, memo, set())
                ext |= d[2]
                if d[0] > worst[0]:
                    worst = d
        ind = sorted(x for x in ext if x.startswith('<간접'))
        note = '따라가지 못한 호출 %d 종 (간접 %d: %s)' % (len(ext), len(ind), ', '.join(ind)[:120])
        if n < minsym:
            bad('%s 소거 대상 본문 %d 개만 발견 (기대 ≥ %d) — 매처가 동작하지 않는다' % (label, n, minsym))
        elif worst[0] == float('inf'):
            bad('%s 경로에 재귀 — 정적 깊이를 구할 수 없다: %s' % (label, ' > '.join(worst[1][:8])))
        elif worst[0] > L:
            bad('%s::scrub_dead_stack %d byte < 호출 사슬 깊이 %d byte: %s' % (label, L, worst[0], ' > '.join(worst[1])))
        else:
            good('%s::scrub_dead_stack %d byte ≥ 가장 깊은 호출 사슬 %d byte (여유 %d, 본문 %d 개): %s' % (
                label, L, worst[0], L - worst[0], n, ' > '.join(worst[1][:9])))
            print('[i]   ' + note)


# --------------------------------------------------------------------------- (3) 키 스케줄 잔류물
def wipes_in_callee(fns, call, idents, need):
    """호출된 Drop/zeroize/drop_glue 본문이 실제로 need byte 이상 0 을 저장하는가.

    반환 (판정, 0 저장 바이트). 본문을 찾지 못하면 (None, 0) — 이름만으로는 인정하지 않는다."""
    f = resolve(fns, call)
    if f is None:       # Mach-O: 식별자로 찾는다 (같은 제네릭의 다른 인스턴스와 구별하지 못한다).
        for name, g in uniq(fns):
            if all(ident_in(name, i) for i in idents):
                f = g
                break
    if f is None:
        return None, 0
    z = zero_bytes(f, 0, len(f.ins), stack_only=False)
    if z >= need:
        return True, z
    # 한 단계 더: Drop 이 zeroize 를 (꼬리)호출하는 형태.
    for i in f.ins:
        if (is_call(i) or is_tail(i)) and any('zeroize' in t for _, t in i.rel):
            g = resolve(fns, i)
            if g is not None and g is not f:
                z2 = zero_bytes(g, 0, len(g.ins), stack_only=False)
                if z2 >= need:
                    return True, z2
    return False, z


def copy_out_last(f):
    """반환 슬롯(스택이 아닌 base)으로의 마지막 q 저장 또는 memcpy 호출의 명령 번호."""
    last = None
    for n, i in enumerate(f.ins):
        if calls(i, 'memcpy') and is_call(i):
            last = n
        if i.mn in ('str', 'stur', 'stp') and re.match(r'^[qd][0-9]+', i.ops):
            mo = mem_operand(i)
            if mo and not stack_base(f, n, mo[0]):
                last = n
    return last


def key_new_check(fns, label, pattern, type_ident, need, memcpy_max=1):
    f = find(fns, pattern)
    if f is None:
        bad('%s 심볼을 찾지 못함 — 검사 불가 (인라인/이름 변경?)' % label)
        return
    ncpy = sum(1 for i in f.ins if is_call(i) and calls(i, 'memcpy'))
    if ncpy > memcpy_max:
        bad('%s: memcpy %d 회 (허용 %d) — 스케줄의 중간 사본 발생' % (label, ncpy, memcpy_max))
        return
    last = copy_out_last(f)
    if last is None:
        bad('%s: 반환 슬롯으로의 복사를 찾지 못함 — 코드 모양이 바뀜, 가드 갱신 필요' % label)
        return
    end = len(f.ins)
    z = zero_bytes(f, last + 1, end)
    callee = None
    for n in range(last + 1, end):
        i = f.ins[n]
        if not (is_call(i) or is_tail(i)):
            continue
        for idents in ((type_ident, 'Drop', 'drop'), (type_ident, 'Zeroize', 'zeroize'), ('drop_glue', type_ident),
                       ('drop_in_place', type_ident)):
            if calls(i, *idents):
                ok, zc = wipes_in_callee(fns, i, idents, need)
                if ok:
                    callee = '%s 호출 (그 본문이 0 저장 %d byte)' % ('::'.join(idents[-2:]), zc)
    if callee:
        good('%s: 반환 슬롯 복사 뒤 소거 = %s' % (label, callee))
    elif z >= need:
        good('%s: 반환 슬롯 복사 뒤 스택 0 저장 %d byte (기준 %d)' % (label, z, need))
    else:
        bad('%s: 반환 슬롯 복사 뒤 staged/scratch 소거가 보이지 않음 (0 저장 %d byte, 기준 %d)' % (label, z, need))


def caller_copy_check(fns):
    """`::new` 호출 직후 창(24 명령)에 스케줄 크기 복사가 없는지 — Engine/DRBG 어댑터/ARIA 복호 모드."""
    sizes = {'AriaKey128': 0xd0, 'AriaKey192': 0xf0, 'AriaKey256': 0x110, 'SeedKey128': 0x80,
             'AriaDecKeys13': 0xd0, 'AriaDecKeys15': 0xf0, 'AriaDecKeys17': 0x110}
    strict = re.compile(r'^<crypto_module::CryptoEngine>::|DrbgBlockCipher>::new$|'
                        r'^<crypto_module::core::aria::AriaKey[0-9]+>::(ecb_decrypt|cbc_decrypt|cbc_decrypt_nopad)$')
    n_strict = n_other = n_warn = 0

    def new_key(i):
        if not is_call(i):
            return None
        for _, t in i.rel:
            if not ident_in(t, 'new') or 'DrbgBlockCipher' in t:
                continue
            m = re.search(r'(AriaKey(?:128|192|256)|SeedKey128)', t)
            if m:
                return m.group(1)
            m = re.search(r'AriaDecKeys<([0-9]+)>', t) or re.search(r'11AriaDecKeysKj([0-9a-f]+)_', t)
            if m:
                v = m.group(1)
                v = {'d': '13', 'f': '15', '11': '17'}.get(v, v)
                return 'AriaDecKeys' + v
        return None

    for name, f in uniq(fns):
        if re.search(r'core::(aria|seed)::((Aria|Seed)Key[0-9]+|AriaDecKeys<[0-9]+>)>::new$', name):
            continue
        warned = False
        for n, i in enumerate(f.ins):
            k = new_key(i)
            if not k:
                continue
            sz = sizes.get(k)
            has_cpy = has_len = False
            vl = vs = 0
            for j in range(n + 1, min(len(f.ins), n + 25)):
                p = f.ins[j]
                if new_key(p):
                    break
                if calls(p, 'memcpy'):
                    has_cpy = True
                o = split_ops(p.ops)
                if p.mn == 'mov' and len(o) == 2 and regnum(o[0]) == 2 and imm(o[1]) == sz:
                    has_len = True
                mo = mem_operand(p)
                if mo and re.match(r'^q[0-9]+', p.ops):
                    cnt = 2 if p.mn in ('ldp', 'stp') else 1
                    if LOAD.match(p.mn) and stack_base(f, j, mo[0]):
                        vl += cnt
                    if STORE.match(p.mn):
                        vs += cnt
            is_strict = strict.search(name) is not None
            if is_strict:
                n_strict += 1
            else:
                n_other += 1
            if (has_cpy and has_len) or (vl >= 6 and vs >= 6):
                if is_strict:
                    bad('%s — %s::new 호출 직후 스케줄 크기(0x%x) 복사' % (name, k, sz))
                elif not warned:
                    print('WARN: %s — %s::new 반환값을 다시 복사 (호출부에서 수정 필요)' % (name, k))
                    warned = True
                    n_warn += 1
    if n_strict < 30:
        bad('Engine/DRBG 어댑터/복호 모드의 ::new 호출 지점 %d 개만 발견 (기대 ≥ 30) — 검사 사각지대' % n_strict)
    else:
        good('Engine/DRBG 어댑터/복호 모드 호출 지점 %d 개 — 호출 직후 스케줄 복사 없음 (FAIL 줄이 없을 때)' % n_strict)
    print('[i] 그 밖의 호출 지점 %d 개 중 WARN 심볼 %d 개' % (n_other, n_warn))


def key_schedule_checks(fns):
    print('== (3) 키 스케줄 잔류물: ARIA / SEED / LEA / HIGHT ==')
    # 기준 = 스케줄 전체 바이트 수 (ARIA: 라운드키 13/15/17 × 16 byte). x86-64 가드의 "16 개 이상"
    # 휴리스틱과 달리 루프 상한(`cmp`/`subs` 계수기)까지 읽어 전체 길이를 요구한다.
    for k, need in (('AriaKey128', 0xd0), ('AriaKey192', 0xf0), ('AriaKey256', 0x110)):
        key_new_check(fns, k + '::new', r'^<crypto_module::core::aria::%s>::new$' % k, k, need)
    for nr, need in (('13', 0xd0), ('15', 0xf0), ('17', 0x110)):
        key_new_check(fns, 'AriaDecKeys<%s>::new' % nr, r'^<crypto_module::core::aria::AriaDecKeys<%s>>::new$' % nr, 'AriaDecKeys', need)
    # SEED: u32 32 개 = 128 byte.
    key_new_check(fns, 'SeedKey128::new', r'^<crypto_module::core::seed::SeedKey128>::new$', 'SeedKey128', 128)
    caller_copy_check(fns)
    for n, need in (('128', 576), ('192', 672), ('256', 768)):
        # LEA: 라운드키 24/28/32 라운드 × 6 워드 × 4 byte. 반환 슬롯 memcpy 뒤 scratch 전체를 0 으로.
        key_new_check(fns, 'LeaKey%s::new' % n, r'^<crypto_module::core::lea::LeaKey%s>::new$' % n, 'LeaKey' + n, need)
        adapter_check(fns, '<LeaKey%s as DrbgBlockCipher>::new' % n, r'core::lea::LeaKey%s as .*DrbgBlockCipher>::new$' % n, ('LeaKey' + n, 'new'))
    # HIGHT: 스택에 놓이는 것은 서브키 SK 128 byte (WK 8 byte 는 반환 슬롯에 직접 쓴다).
    key_new_check(fns, 'HightKey128::new', r'^<crypto_module::core::hight::HightKey128>::new$', 'HightKey128', 128, memcpy_max=1)
    adapter_check(fns, '<HightKey128 as DrbgBlockCipher>::new', r'core::hight::HightKey128 as .*DrbgBlockCipher>::new$', ('HightKey128', 'new'))


def adapter_check(fns, label, pattern, idents):
    f = find(fns, pattern)
    if f is None:
        bad('%s 심볼을 찾지 못함 — 검사 불가' % label)
        return
    if not any((is_call(i) or is_tail(i)) and calls(i, *idents) and not any('DrbgBlockCipher' in t for _, t in i.rel)
               for i in f.ins):
        bad('%s 가 키 스케줄 본체를 호출하지 않음 — 인라인 사본이 가드를 벗어남' % label)
    elif any(calls(i, 'memcpy') for i in f.ins):
        bad('%s 에 memcpy — 라운드키 테이블의 미소거 스택 사본 의심' % label)
    else:
        good('%s → 본체 호출, 테이블 memcpy 없음' % label)


# --------------------------------------------------------------------------- (4) HIGHT 모드
def hight_checks(fns):
    print('== (4) HIGHT: PKCS#7 unpad 단일 분기 · 블록 슬롯 소거 ==')
    found = False
    for pat in (r'^<crypto_module::core::hight::HightKey128>::cbc_decrypt$', r'core::hight::hight_cbc_decrypt_pkcs7$'):
        f = find(fns, pat)
        if f is None:
            continue
        # black_box(diff): `strb wA, [sp|x29, #o]` → `ldrb wB, [같은 슬롯]` → `cbz/cbnz wB`.
        for n in range(len(f.ins) - 2):
            a = f.ins[n]
            if a.mn not in ('strb', 'sturb') or mem_operand(a)[0] not in ('sp', 'x29') or split_ops(a.ops)[0] == 'wzr':
                continue
            slot = a.ops.split(',', 1)[1].strip()
            for k in range(n + 1, min(len(f.ins), n + 4)):
                b = f.ins[k]
                if b.mn in ('ldrb', 'ldurb') and b.ops.split(',', 1)[1].strip() == slot:
                    r = regnum(split_ops(b.ops)[0])
                    for j in range(k + 1, min(len(f.ins), k + 3)):
                        c = f.ins[j]
                        if c.mn in ('cbz', 'cbnz') and regnum(split_ops(c.ops)[0]) == r:
                            found = True
                            between = [x for x in f.ins[n + 1:j] if COND.match(x.mn)]
                            rng = None
                            for q in range(max(0, n - 60), n):
                                x = f.ins[q]
                                if x.mn == 'cmp' and re.search(r'^w[0-9]+, #0x[78]$', x.ops):
                                    for y in f.ins[q + 1:q + 4]:
                                        if re.match(r'^b\.(hi|ls|hs|lo|cs|cc)$', y.mn):
                                            rng = x
                            if between:
                                bad('HIGHT PKCS#7 unpad: black_box spill 과 판정 사이에 조건 분기 — ' + str(between[0]))
                            elif rng is not None:
                                bad('HIGHT PKCS#7 unpad: pad 길이(비밀) 범위에 대한 별도 분기 — ' + str(rng))
                            else:
                                good('HIGHT PKCS#7 unpad: black_box spill 에 대한 단일 분기 (%s)' % str(c).strip())
                            break
                    if found:
                        break
            if found:
                break
        if found:
            break
    if not found:
        bad('HIGHT PKCS#7 unpad 의 black_box spill 비교(strb → ldrb → cbz)를 찾지 못함 — 배리어 유실 또는 심볼 변경')

    for label, pat in (('HightKey128::ecb_encrypt', r'^<crypto_module::core::hight::HightKey128>::ecb_encrypt$'),
                       ('HightKey128::cbc_encrypt_nopad', r'^<crypto_module::core::hight::HightKey128>::cbc_encrypt_nopad$')):
        f = find(fns, pat)
        if f is None:
            bad('%s 심볼을 찾지 못함 — 검사 불가' % label)
            continue
        # encrypt_block 의 &block 인자(x1) = `add x1, sp, #N` / `mov x1, sp` / `sub x1, x29, #N`.
        slot, last = None, None
        for n, i in enumerate(f.ins):
            if not (is_call(i) and calls(i, 'HightKey128', 'encrypt_block')):
                continue
            for k in range(n - 1, max(-1, n - 24), -1):
                o = split_ops(f.ins[k].ops)
                if not o or regnum(o[0]) != 1 or NO_DEST.match(f.ins[k].mn):
                    continue
                if f.ins[k].mn == 'mov' and o[1] == 'sp':
                    slot, last = ('sp', 0), n
                elif f.ins[k].mn == 'add' and o[1] in ('sp', 'x29') and imm(o[2]) is not None:
                    slot, last = (o[1], imm(o[2])), n
                elif f.ins[k].mn == 'sub' and o[1] == 'x29' and imm(o[2]) is not None:
                    slot, last = ('x29', -imm(o[2])), n
                break
        if slot is None:
            bad('%s: encrypt_block 호출의 스택 블록 인자를 찾지 못함 — 코드 모양이 바뀜, 가드 갱신 필요' % label)
            continue
        covered = set()
        for i in f.ins[last + 1:]:
            if i.mn not in ('strb', 'sturb') or split_ops(i.ops)[0] != 'wzr':
                continue
            mo = mem_operand(i)
            if mo[0] != slot[0]:
                continue
            off = imm(mo[1]) if len(mo) > 1 else 0
            if off is not None and slot[1] <= off < slot[1] + 8:
                covered.add(off)
        if len(covered) < 8:
            bad('%s: 블록 슬롯 [%s, #0x%x] 이 마지막 encrypt_block 호출 뒤에 8 byte 전부 소거되지 않음 (%d byte) — 평문 블록 잔류' % (
                label, slot[0], slot[1] & 0xffffffff, len(covered)))
        else:
            good('%s: 블록 슬롯 [%s, #%s0x%x] 바이트 0 저장 8 개 (마지막 호출 이후)' % (label, slot[0], '-' if slot[1] < 0 else '', abs(slot[1])))


# --------------------------------------------------------------------------- (5) HMAC / KBKDF / SHA-2
def sp_off(mo):
    if mo[0] != 'sp':
        return None
    return 0 if len(mo) == 1 else imm(mo[1])


def hmac_key_setup(kc, hm, hs, block, digest):
    label = '(a) ' + hm
    N = find(kc, r'core::mac::%s>::new$' % hm)
    if N is None:
        bad('%s::new 심볼을 찾지 못함 (kcavp 빌드)' % label)
        return
    B = find(kc, r'core::mac::%s>::init_in_place$' % hm)
    if B is None:
        bad('%s::init_in_place 심볼을 찾지 못함 (인라인?) — 검사 불가' % label)
        return
    nupd = first_call(B, hs, 'update')
    if nupd is None:
        bad('%s::init_in_place 에서 %s::update 호출을 찾지 못함 — 검사 불가 (인라인?)' % (label, hs))
        return
    zs = zero_vec_state(B)
    # 0 저장으로 덮인 sp 오프셋 → 그 저장의 마지막 명령 번호.
    wipe = {}
    for n in range(len(B.ins)):
        si = store_info(B, n, zs[n])
        if si and si[2] and si[0] == 'sp':
            off = sp_off(mem_operand(B.ins[n]))
            if off is not None:
                for k in range(si[1]):
                    wipe[off + k] = n
    zb = zero_bytes(B, 0, len(B.ins))
    if zb < digest:
        bad('%s::init_in_place: 스택 0 저장 %d byte < H(key) %d byte — 긴 키 경로의 다이제스트 소거 유실?' % (label, zb, digest))
        return
    unw = []
    for n, i in enumerate(B.ins):
        mo = mem_operand(i)
        if not mo or mo[0] != 'sp' or not re.match(r'^[qd][0-9]+', i.ops):
            continue
        off = sp_off(mo)
        size = 16 * (2 if i.mn in ('stp', 'ldp') else 1)
        is_store = STORE.match(i.mn) and n < nupd and not store_info(B, n, zs[n])[2]
        is_load = LOAD.match(i.mn) and n > nupd
        if (is_store or is_load) and (off is None or any(wipe.get(off + k, -1) <= n for k in range(size))):
            # 적재가 소거된 슬롯(다이제스트)에서 온 것이면 소거가 적재 뒤에 있어야 한다.
            unw.append(i)
    if unw:
        bad('%s::init_in_place: 벡터 레지스터 스택 저장/재적재 중 이후 소거되지 않는 슬롯:' % label)
        for i in unw:
            print('        ' + str(i))
        return
    good('%s::init_in_place: update 이전 벡터 스택 저장·이후 재적재 모두 소거 범위 안 (스택 0 저장 %d byte)' % (label, zb))

    ninit = first_call(N, hm, 'init_in_place')
    if ninit is None:
        bad('%s::new 에서 init_in_place 호출을 찾지 못함 — 검사 불가' % label)
        return
    # init_in_place 에 넘긴 x0 = 지역 컨텍스트의 스택 위치 C. 이후 memcpy 중 원본이
    # [C, C+2*블록) 인 것(= 키 설정된 컨텍스트 반출)은 1 회 이하, 목적지는 스택이 아니어야 한다.
    # (원본이 다른 곳인 memcpy — 빈 컨텍스트로 지역 사본을 덮는 것 — 은 세지 않는다.)
    C = addr_of(N, ninit, 0)
    if C[0] not in ('sp', 'x29'):
        bad('%s::new: init_in_place 에 넘긴 컨텍스트의 스택 위치를 추적하지 못함 — 검사 불가' % label)
        return
    nmc = 0
    for n in range(ninit + 1, len(N.ins)):
        i = N.ins[n]
        if not (is_call(i) and calls(i, 'memcpy')):
            continue
        src, dst = addr_of(N, n, 1), addr_of(N, n, 0)
        if src[0] == C[0] and C[1] <= src[1] < C[1] + 2 * block:
            nmc += 1
            if dst[0] in ('sp', 'x29'):
                bad('%s::new: 키 설정된 컨텍스트가 다른 스택 슬롯으로 memcpy 됨' % label)
                return
    if nmc > 1:
        bad('%s::new: 키 설정된 컨텍스트 반출 memcpy %d 회 (허용 1: 반환 슬롯)' % (label, nmc))
        return
    end = first_ret_after(N, ninit)
    zpad = zero_bytes(N, ninit + 1, end, byte_only=True)
    st = any(calls(i, hs, 'Drop', 'drop') or calls(i, 'drop_glue', hs) for i in N.ins[ninit + 1:end])
    if not st:
        st = zero_bytes(N, ninit + 1, end) - zpad >= 32
    # 컨텍스트 전체를 외곽 drop glue 하나로 소거하는 형태 (`drop_glue::<HmacShaNNN>`): x86 가드와
    # 같은 규칙 — 반출 이후 첫 ret 이전에 그 호출이 있고, glue 본문이 패드 + 해시 상태 이상을
    # 0 으로 쓰면 인정한다 (무관한 수정으로 인라인 결정이 바뀌면 이 형태가 나온다).
    if zpad < block or not st:
        if any(calls(i, 'drop_glue', 'core::mac::' + hm) for i in N.ins[ninit + 1:end]):
            G = find(kc, r'drop_glue::<crypto_module::core::mac::%s>$' % hm)
            if G is not None:
                gz = zero_bytes(G, 0, len(G.ins), stack_only=False)
                if gz >= block + 32:
                    good('%s::new: 반환 슬롯으로 복사 후 지역 사본 소거 (외곽 drop glue 가 %d byte 를 0 으로 씀, memcpy %d 회)' % (label, gz, nmc))
                    return
    if zpad < block:
        bad('%s::new: 컨텍스트 반출 이후 첫 ret 이전에 패드 %d byte 소거 없음 (바이트 0 저장 %d) — 키 설정된 컨텍스트의 스택 사본 잔류' % (label, block, zpad))
    elif not st:
        bad('%s::new: 컨텍스트 반출 이후 첫 ret 이전에 inner 해시 상태 소거 없음' % label)
    else:
        good('%s::new: 반환 슬롯으로 복사 후 지역 사본 소거 (패드 바이트 0 저장 %d, 해시 상태 Drop/인라인, memcpy %d 회)' % (label, zpad, nmc))


def fip_wipes(kc, label, type_pat, type_ident, need):
    F = find(kc, r'%s>::finalize_in_place$' % type_pat)
    if F is None:
        bad('%s::finalize_in_place 심볼을 찾지 못함 (인라인?)' % label)
        return
    end = first_ret_after(F, 0)
    z = zero_bytes(F, 0, end, stack_only=False, byte_only=True)
    zany = zero_bytes(F, 0, end, stack_only=False)
    if z >= need:
        good('%s::finalize_in_place: 첫 ret 이전 바이트 0 저장 %d 개 (기준 %d)' % (label, z, need))
    elif any(calls(i, type_ident, 'Zeroize', 'zeroize') for i in F.ins[:end]):
        good('%s::finalize_in_place: 첫 ret 이전 Zeroize::zeroize 호출로 소거' % label)
    elif zany >= need:
        good('%s::finalize_in_place: 첫 ret 이전 0 저장 %d byte (워드 단위, 기준 %d)' % (label, zany, need))
    else:
        bad('%s::finalize_in_place: 첫 ret 이전 %d byte 소거를 찾지 못함 (바이트 %d, 전체 %d)' % (label, need, z, zany))


def no_struct_copy(f, label, lo):
    big = []
    for n in range(lo, len(f.ins)):
        i = f.ins[n]
        if is_call(i) and calls(i, 'memcpy'):
            for k in range(n - 1, max(lo, n - 7), -1):
                o = split_ops(f.ins[k].ops)
                if f.ins[k].mn == 'mov' and o and regnum(o[0]) == 2 and len(o) == 2 and imm(o[1]) is not None:
                    if imm(o[1]) >= 64:
                        big.append(imm(o[1]))
                    break
    if big:
        bad('%s: 상수 크기 memcpy (byte: %s) — 컨텍스트 by-value 이동' % (label, big))
        return False
    def on_stack(n, i):
        mo = mem_operand(i)
        return mo and stack_base(f, n, mo[0])
    run = best = 0
    loaded = set()
    for n, i in enumerate(f.ins):
        if n < lo:
            continue
        if re.match(r'^q[0-9]+', i.ops) and on_stack(n, i):
            regs = split_ops(i.ops)[:2 if i.mn in ('ldp', 'stp') else 1]
            if LOAD.match(i.mn):
                loaded.update(regs)
                continue
            if STORE.match(i.mn):
                c = sum(1 for r in regs if r in loaded)
                loaded.difference_update(regs)
                if c:
                    run += c
                    best = max(best, run)
                    continue
        run = 0
        loaded = set()
    if best >= 4:
        bad('%s: 벡터 스택→스택 연속 복사 %d 개(16 byte 단위) — 인라인된 구조체 복사 의심' % (label, best))
        return False
    return True


def hmac_caller(fns, label, pattern, hm):
    f = find(fns, pattern)
    if f is None:
        bad('(b) %s 심볼을 찾지 못함' % label)
        return
    ninit = first_call(f, hm, 'init_in_place')
    if ninit is None:
        bad('(b) %s: %s::init_in_place 호출을 찾지 못함 — 검사 불가 (new()? by-value 이동?)' % (label, hm))
        return
    if not no_struct_copy(f, '(b) ' + label, ninit):
        return
    if any(calls(i, hm, 'finalize') for i in f.ins):
        bad('(b) %s: by-value %s::finalize 호출 — 원본 컨텍스트가 소거되지 않음' % (label, hm))
        return
    if not any(calls(i, hm, 'finalize_in_place') and reaches_ret(f, n + 1) for n, i in enumerate(f.ins)):
        bad('(b) %s: ret 에 도달하는 경로 위의 %s::finalize_in_place 호출을 찾지 못함' % (label, hm))
        return
    good('(b) %s: 구조체 크기 복사 없음, 정상 경로에서 finalize_in_place 호출' % label)


def oneshot_hash(kc, fn, hs):
    f = find(kc, r'^crypto_module::core::hash::%s$' % fn)
    if f is None:
        bad('(h) hash::%s 심볼을 찾지 못함' % fn)
        return
    if any(calls(i, hs, 'finalize') for i in f.ins):
        bad('(h) hash::%s: by-value %s::finalize 호출 — 해시 상태 원본이 소거되지 않음' % (fn, hs))
    elif not any(calls(i, hs, 'finalize_in_place') and (is_tail(i) or reaches_ret(f, n + 1)) for n, i in enumerate(f.ins)):
        bad('(h) hash::%s: ret 에 도달하는 경로 위의 %s::finalize_in_place 호출을 찾지 못함' % (fn, hs))
    else:
        good('(h) hash::%s: by-value finalize 없음, 정상 경로에서 finalize_in_place 호출' % fn)


def hmac_verify(kc, hm):
    f = find(kc, r'core::mac::%s>::verify$' % hm)
    if f is None:
        bad('(c) %s::verify 심볼을 찾지 못함 (kcavp 빌드)' % hm)
        return
    fin = first_call(f, hm, 'finalize_in_place')
    if fin is None:
        fin = first_call(f, hm, 'finalize')
    if fin is None:
        bad('(c) %s::verify: finalize 호출 앵커를 찾지 못함 (인라인?)' % hm)
        return
    sel = [n for n in range(fin, len(f.ins)) if re.match(r'^(csel|cset|csetm|csinc|csinv|csneg|cinc|cneg)$', f.ins[n].mn)]
    if not sel:
        bad('(c) %s::verify: finalize 이후 csel/cset 을 찾지 못함 — 비교가 분기로 컴파일?' % hm)
        return
    data = loops = 0
    for n in range(fin, sel[-1]):
        i = f.ins[n]
        if not COND.match(i.mn):
            continue
        # 허용: 즉시값 비교 직후의 역방향 분기 = 고정 횟수 소거 루프 back-edge.
        t = branch_target(i)
        if t is not None and t < i.addr and branch_is_public(f, n):
            loops += 1
        else:
            data += 1
    if data:
        bad('(c) %s::verify: finalize 호출 ~ 최종 csel/cset 사이 조건 분기 %d 개 — ct_eq 조기 종료 의심' % (hm, data))
    else:
        good('(c) %s::verify: finalize 호출 ~ 최종 csel/cset 사이 데이터 의존 조건 분기 0 개 (소거 루프 back-edge %d 개 제외)' % (hm, loops))


def hmac_checks(fns, kc):
    print('== (5) HMAC / KBKDF / SHA-2 잔류물 ==')
    hmac_key_setup(kc, 'HmacSha256', 'Sha256', 64, 32)
    hmac_key_setup(kc, 'HmacSha512', 'Sha512', 128, 64)
    hmac_caller(fns, 'mac::hmac_sha256', r'^crypto_module::core::mac::hmac_sha256$', 'HmacSha256')
    hmac_caller(fns, 'mac::hmac_sha512', r'^crypto_module::core::mac::hmac_sha512$', 'HmacSha512')
    hmac_caller(fns, 'kbkdf::kbkdf_counter_hmac_sha256', r'^crypto_module::core::kbkdf::kbkdf_counter_hmac_sha256$', 'HmacSha256')
    fip_wipes(kc, '(b) HmacSha256', r'core::mac::HmacSha256', 'HmacSha256', 64)
    fip_wipes(kc, '(b) HmacSha512', r'core::mac::HmacSha512', 'HmacSha512', 128)
    for fn, hs in (('sha256', 'Sha256'), ('sha224', 'Sha224'), ('sha512', 'Sha512'), ('sha384', 'Sha384')):
        oneshot_hash(kc, fn, hs)
    for hs, need in (('Sha256', 64), ('Sha224', 64), ('Sha512', 128), ('Sha384', 128)):
        fip_wipes(kc, '(h) ' + hs, r'core::hash::' + hs, hs, need)
    hmac_verify(kc, 'HmacSha256')
    hmac_verify(kc, 'HmacSha512')


# --------------------------------------------------------------------------- main
def main(argv):
    args = {}
    for a in argv[1:]:
        k, _, v = a.partition('=')
        args[k] = v
    if '--default' not in args or '--kcavp' not in args:
        print('usage: check_aarch64.py --default=ASM --kcavp=ASM [--sym-default=F] [--sym-kcavp=F] [--deps-dir=DIR] [--scrub-bytes=0xN]')
        return 2
    fns = load(args['--default'], args.get('--sym-default'))
    kc = load(args['--kcavp'], args.get('--sym-kcavp'))
    for label, d in (('기본', fns), ('kcavp', kc)):
        if len(d) < 300 or not any(i.mn == 'ret' for f in d.values() for i in f.ins):
            print('FAIL: %s disassembly 에서 심볼 %d 개만 읽힘 — objdump 출력 형식 변화?' % (label, len(d)))
            return 1
        if not any(re.match(r'^(aese|cbz|cbnz|adrp)$', i.mn) for f in d.values() for i in f.ins):
            print('FAIL: %s disassembly 가 AArch64 가 아니다' % label)
            return 1
    sb = int(args['--scrub-bytes'], 16) if args.get('--scrub-bytes') else None
    if '--frames' in args:
        for name, f in sorted(fns.items(), key=lambda kv: -frame_size(kv[1]))[:int(args['--frames'] or 30)]:
            print('%8d  %s' % (frame_size(f), name))
        return 0
    ct_checks(fns)
    L, KL = scrub_checks(fns, sb)
    deps = []
    if args.get('--deps-dir'):
        import glob
        for a in sorted(glob.glob(args['--deps-dir'] + '/*.asm')):
            deps.append(load(a, a[:-4] + '.sym'))
    depth_checks(fns, deps, L, KL)
    key_schedule_checks(fns)
    hight_checks(fns)
    hmac_checks(fns, kc)
    return 1 if fail else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
