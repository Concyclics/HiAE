"""Instruction representation, machine models and list scheduler for the
VAES kernel generator (gen_vaes.py).

Instructions are AT&T-syntax strings with explicit read/write sets:
vector registers by physical index (v0..v31, width independent), GPRs,
opmask registers and memory regions. Straight-line blocks are reordered by a
critical-path list scheduler driven by a per-microarchitecture latency and
port model; all register (RAW/WAR/WAW) and memory dependencies are kept, so
in-place operation (dst == src) stays exact.
"""
from collections import defaultdict

# ---------------------------------------------------------------- operands


class V:
    """A vector register by physical index; .x/.y/.z give the names."""
    __slots__ = ('i',)

    def __init__(self, i):
        assert 0 <= i < 32
        self.i = i

    @property
    def x(self):
        return f'%xmm{self.i}'

    @property
    def y(self):
        return f'%ymm{self.i}'

    @property
    def z(self):
        return f'%zmm{self.i}'

    def w(self, width):
        return {128: self.x, 256: self.y, 512: self.z}[width]

    def __repr__(self):
        return f'v{self.i}'

    def __eq__(self, o):
        return isinstance(o, V) and o.i == self.i

    def __hash__(self):
        return hash(('v', self.i))


class Mem:
    """Memory operand: base register (64-bit name without %), displacement,
    access size in bytes and an alias region. Regions: 'src', 'dst' (may be
    the same buffer: in-place), 'state', 'stack', 'const', 'key', 'nonce',
    'tag', 'ad'. 'io' accesses alias each other by byte range (dst == src or
    disjoint); other regions are disjoint from each other."""
    __slots__ = ('base', 'disp', 'size', 'region', 'index', 'scale', 'sym')

    def __init__(self, base, disp=0, size=16, region='state', index=None, scale=1, sym=None):
        self.base, self.disp, self.size, self.region = base, disp, size, region
        self.index, self.scale, self.sym = index, scale, sym

    def __str__(self):
        if self.sym is not None:
            d = f'{self.sym}+{self.disp}' if self.disp else self.sym
            return f'{d}(%rip)'
        d = str(self.disp) if self.disp else ''
        if self.index is not None:
            return f'{d}(%{self.base},%{self.index},{self.scale})'
        return f'{d}(%{self.base})'

    def regs(self):
        r = {self.base} if self.sym is None else set()
        if self.index is not None:
            r.add(self.index)
        return r

    def alias(self, o):
        io = ('src', 'dst')
        if self.region in io and o.region in io:
            pass
        elif self.region != o.region:
            return False
        if self.index is not None or o.index is not None:
            return True
        if self.region == o.region and self.base != o.base and self.region not in io:
            return True
        a0, a1 = self.disp, self.disp + self.size
        b0, b1 = o.disp, o.disp + o.size
        return a0 < b1 and b0 < a1


# ---------------------------------------------------------------- instructions


class Ins:
    """One instruction. cls: model class ('aes', 'alu', 'shuf', 'perm',
    'load', 'store', 'mov', 'kop', 'gpr', 'ins', 'ext', 'nop').
    width: 128/256/512 for vector ops (port occupancy)."""
    __slots__ = ('text', 'cls', 'width', 'rd', 'wr', 'mrd', 'mwr', 'barrier', 'chain')

    def __init__(self, text, cls, width=128, rd=(), wr=(), mrd=None, mwr=None, barrier=False):
        self.text, self.cls, self.width = text, cls, width
        self.rd, self.wr = set(rd), set(wr)
        self.mrd, self.mwr = mrd, mwr
        self.barrier = barrier
        self.chain = 0

    def __repr__(self):
        return self.text


def _vr(r):
    return ('v', r.i)


def _key(o):
    if isinstance(o, V):
        return {('v', o.i)}
    if isinstance(o, Mem):
        return {('g', b) for b in o.regs()}
    return set()


def _name(o, width):
    if isinstance(o, V):
        return o.w(width)
    if isinstance(o, Mem):
        return str(o)
    return o


# ---------------------------------------------------------------- machine models


class Model:
    """Latency and port model. ports[cls] lists the pipes an op may use;
    occupancy[(cls, width)] gives cycles a pipe stays busy (Zen 4 executes
    512-bit ops in two halves). Bypass: extra latency on producer->consumer
    edges between the AES unit and other vector units."""

    def __init__(self, name, lat, ports, width, occ512=1, bypass_aes=0, loads=2, stores=1,
                 store512=1, alu_ports_512=None, shuf_ports_512=None, aes_ports_512=None):
        self.name, self.lat, self.ports, self.width = name, lat, ports, width
        self.occ512, self.bypass_aes = occ512, bypass_aes
        self.loads, self.stores, self.store512 = loads, stores, store512
        self.p512 = {'alu': alu_ports_512, 'shuf': shuf_ports_512, 'perm': shuf_ports_512,
                     'aes': aes_ports_512, 'ins': shuf_ports_512, 'ext': shuf_ports_512}

    def latency(self, a, b):
        lat = self.lat.get(a.cls, 1)
        if self.bypass_aes and (a.cls == 'aes') != (b.cls == 'aes') and \
                a.cls not in ('load', 'store', 'gpr', 'kop') and b.cls not in ('store', 'gpr', 'kop', 'load'):
            lat += self.bypass_aes
        return lat

    def pipes(self, ins):
        if ins.width == 512 and self.p512.get(ins.cls) is not None:
            return self.p512[ins.cls]
        return self.ports.get(ins.cls, ())

    def occupancy(self, ins):
        if ins.width == 512 and ins.cls in ('aes', 'alu', 'shuf', 'perm', 'ins', 'ext'):
            return self.occ512
        return 1


VEC = ('aes', 'alu', 'shuf', 'perm', 'ins', 'ext')

MODELS = {
    # Zen 4: 4 FP pipes, 256-bit (512-bit ops occupy a pipe for two cycles).
    'zen4': Model('zen4', {'aes': 4, 'alu': 1, 'shuf': 2, 'perm': 5, 'ins': 1, 'ext': 4,
                           'load': 7, 'store': 1, 'mov': 0, 'kop': 1, 'gpr': 1},
                  {'aes': (0, 1), 'alu': (0, 1, 2, 3), 'shuf': (1, 2), 'perm': (1, 2),
                   'ins': (1, 2), 'ext': (1, 2)}, width=6, occ512=2, loads=3, stores=2,
                  store512=2),
    # Zen 5: 4 FP pipes, native 512-bit, 2-cycle integer vector latency.
    'zen5': Model('zen5', {'aes': 4, 'alu': 2, 'shuf': 2, 'perm': 5, 'ins': 2, 'ext': 5,
                           'load': 7, 'store': 1, 'mov': 0, 'kop': 1, 'gpr': 1},
                  {'aes': (0, 1), 'alu': (0, 1, 2, 3), 'shuf': (1, 2), 'perm': (1, 2),
                   'ins': (1, 2), 'ext': (1, 2)}, width=8, occ512=1, loads=2, stores=2,
                  store512=1),
    # Ice Lake / Sapphire Rapids: p0 p1 p5 (512-bit: p0 (fused p01) and p5),
    # 3-cycle AES with a 2-cycle round trip penalty between AES and other ops.
    'icl': Model('icl', {'aes': 3, 'alu': 1, 'shuf': 1, 'perm': 3, 'ins': 3, 'ext': 3,
                         'load': 6, 'store': 1, 'mov': 0, 'kop': 1, 'gpr': 1},
                 {'aes': (0, 1), 'alu': (0, 1, 5), 'shuf': (1, 5), 'perm': (5,),
                  'ins': (5,), 'ext': (5,)}, width=5, occ512=1, bypass_aes=1, loads=2,
                 stores=2, store512=1, alu_ports_512=(0, 5), shuf_ports_512=(5,),
                 aes_ports_512=(0,)),
}
MODELS['spr'] = MODELS['icl']
# The previous round's heuristic (4 issue slots, AES 3, at most 2 AES/cycle).
MODELS['tunedlike'] = Model('tunedlike', {'aes': 3, 'alu': 1, 'shuf': 1, 'perm': 3, 'ins': 1, 'ext': 3,
                                          'load': 5, 'store': 1, 'mov': 0, 'kop': 1, 'gpr': 1},
                            {'aes': (0, 1), 'alu': (0, 1, 2, 3), 'shuf': (0, 1, 2, 3), 'perm': (1, 2),
                             'ins': (1, 2), 'ext': (1, 2)}, width=4, loads=4, stores=4)


# ---------------------------------------------------------------- scheduler


def schedule(block, model):
    """Critical-path list scheduling of a straight-line list of Ins."""
    n = len(block)
    if n <= 2:
        return list(block)
    deps = [dict() for _ in range(n)]   # i -> {pred: latency}
    last_w = {}
    reads_since = defaultdict(list)
    mem_ops = []
    for i, ins in enumerate(block):
        d = deps[i]
        for r in ins.rd:
            p = last_w.get(r)
            if p is not None:
                d[p] = max(d.get(p, 0), model.latency(block[p], ins))
        for r in ins.wr:
            p = last_w.get(r)
            if p is not None:
                d[p] = max(d.get(p, 0), 0)
            for q in reads_since[r]:
                if q != i:
                    d[q] = max(d.get(q, 0), 0)
        for r in ins.wr:
            last_w[r] = i
            reads_since[r] = []
        for r in ins.rd:
            if r not in ins.wr:
                reads_since[r].append(i)
        # memory
        for (j, rd, wr) in mem_ops:
            if ins.mrd is not None and wr is not None and ins.mrd.alias(wr):
                d[j] = max(d.get(j, 0), 5)
            if ins.mwr is not None and wr is not None and ins.mwr.alias(wr):
                d[j] = max(d.get(j, 0), 0)
            if ins.mwr is not None and rd is not None and ins.mwr.alias(rd):
                d[j] = max(d.get(j, 0), 0)
        if ins.mrd is not None or ins.mwr is not None:
            mem_ops.append((i, ins.mrd, ins.mwr))
        if ins.barrier:
            for j in range(i):
                d[j] = max(d.get(j, 0), 0)
    succ = [dict() for _ in range(n)]
    for i, d in enumerate(deps):
        for p, l in d.items():
            succ[p][i] = l
    crit = [0] * n
    for i in range(n - 1, -1, -1):
        own = model.lat.get(block[i].cls, 1)
        crit[i] = max([l + crit[j] for j, l in succ[i].items()] + [own]) + block[i].chain
    npred = [len(d) for d in deps]
    ready_at = [0] * n
    ready = [i for i in range(n) if npred[i] == 0]
    out = []
    cycle = 0
    busy = defaultdict(int)  # pipe -> cycle when free
    while len(out) < n:
        slots = model.width
        loads = stores = 0
        progressed = True
        while slots > 0 and progressed:
            progressed = False
            cand = sorted((i for i in ready if ready_at[i] <= cycle), key=lambda i: (-crit[i], i))
            for i in cand:
                ins = block[i]
                pipe = None
                if ins.cls in VEC:
                    ps = model.pipes(ins)
                    free = [p for p in ps if busy[p] <= cycle]
                    if not free:
                        continue
                    pipe = free[0]
                elif ins.cls == 'load':
                    if loads >= model.loads:
                        continue
                elif ins.cls == 'store':
                    if stores >= model.stores:
                        continue
                if pipe is not None:
                    busy[pipe] = cycle + model.occupancy(ins)
                if ins.cls == 'load':
                    loads += 1
                if ins.cls == 'store':
                    stores += 1 if ins.width < 512 else model.store512
                ready.remove(i)
                out.append(i)
                slots -= 1
                for j, l in succ[i].items():
                    npred[j] -= 1
                    ready_at[j] = max(ready_at[j], cycle + l)
                    if npred[j] == 0:
                        ready.append(j)
                progressed = True
                break
        cycle += 1
        if cycle > 100000:
            raise RuntimeError('scheduler stuck')
    return [block[i] for i in out]


# ---------------------------------------------------------------- assembler builder


class Asm:
    """Collects lines; vector instructions go into the current straight-line
    block, which is scheduled when a label, branch or flush is emitted."""

    def __init__(self, model, sched=True):
        self.model, self.sched = model, sched
        self.lines = []
        self.block = []
        self.nlabel = 0

    # --- block management
    def flush(self):
        if self.block:
            blk = schedule(self.block, self.model) if self.sched else self.block
            self.lines += ['    ' + b.text for b in blk]
            self.block = []

    def raw(self, line):
        self.flush()
        self.lines.append(line)

    def label(self, name):
        self.flush()
        self.lines.append(f'{name}:')

    def newlabel(self, stem='L'):
        self.nlabel += 1
        return f'.L{stem}_{self.nlabel}'

    def comment(self, text):
        self.flush()
        self.lines.append(f'    /* {text} */')

    def add(self, ins):
        self.block.append(ins)
        return ins

    # --- GPR / control (unscheduled, flush first)
    def g(self, text):
        """A GPR/control instruction emitted in program order (flushes)."""
        self.raw('    ' + text)

    def gs(self, text, rd=(), wr=(), cls='gpr', mrd=None, mwr=None):
        """A GPR instruction scheduled inside the block (explicit regs)."""
        return self.add(Ins(text, cls, rd={('g', r) for r in rd}, wr={('g', r) for r in wr},
                            mrd=mrd, mwr=mwr))

    # --- vector instruction helpers (AT&T operand order)
    def _op(self, mnem, cls, width, srcs, dst, extra_rd=(), mask=None, zero=False, imm=None,
            dst_is_src=False):
        names = [_name(s, width) for s in srcs]
        rd = set()
        mrd = None
        for s in srcs:
            rd |= _key(s)
            if isinstance(s, Mem):
                mrd = s
        wr = set()
        mwr = None
        if isinstance(dst, Mem):
            rd |= _key(dst)
            mwr = dst
            dn = str(dst)
        else:
            wr |= _key(dst)
            dn = _name(dst, width)
            if dst_is_src:
                rd |= _key(dst)
        if mask is not None:
            rd.add(('k', mask))
            dn += f'{{%k{mask}}}' + ('{z}' if zero else '')
            if not zero and not isinstance(dst, Mem):
                rd |= _key(dst)  # merge masking reads the destination
        ops = ([f'${imm}'] if imm is not None else []) + names + [dn]
        text = f'{mnem} ' + ', '.join(ops)
        return self.add(Ins(text, cls, width, rd | set(extra_rd), wr, mrd, mwr))

    def aesenc(self, key, state, dst, w=128):
        return self._op('vaesenc', 'aes', w, [key, state], dst)

    def aesenclast(self, key, state, dst, w=128):
        return self._op('vaesenclast', 'aes', w, [key, state], dst)

    def xor(self, a, b, dst, w=128, mask=None, zero=False):
        # a may be a memory operand (EVEX/VEX allow memory as the first AT&T source)
        mn = 'vpxor' if (w < 512 and mask is None and all(not isinstance(x, V) or x.i < 16
                                                          for x in (a, b, dst))) else 'vpxorq'
        return self._op(mn, 'alu', w, [a, b], dst, mask=mask, zero=zero)

    def tern(self, imm, c, b, a, w=128):
        """vpternlogq $imm, c, b, a : a = f(a, b, c)."""
        return self._op('vpternlogq', 'alu', w, [c, b], a, imm=imm, dst_is_src=True)

    def shufb(self, ctl, src, dst, w=128):
        mn = 'vpshufb'
        return self._op(mn, 'shuf', w, [ctl, src], dst)

    def alignr(self, imm, a, b, dst, w=128):
        return self._op('vpalignr', 'shuf', w, [a, b], dst, imm=imm)

    def permt2q(self, idx_and_dst, a, b, w=512):
        """vpermt2q b, a, d : d = perm(d_index, a (table 1), b (table 2))."""
        return self._op('vpermt2q', 'perm', w, [b, a], idx_and_dst, dst_is_src=True)

    def permi2q(self, idx_dst, t1, t2, w=512):
        """vpermi2q t2, t1, idx : idx = perm(idx, t1, t2)."""
        return self._op('vpermi2q', 'perm', w, [t2, t1], idx_dst, dst_is_src=True)

    def valignq(self, imm, hi, lo, dst, w=512):
        return self._op('valignq', 'perm', w, [lo, hi], dst, imm=imm)

    def shufi64x2(self, imm, b, a, dst, w=512):
        return self._op('vshufi64x2', 'perm', w, [b, a], dst, imm=imm)

    def vinserti(self, imm, x, z, dst, w=512):
        text = f'vinserti32x4 ${imm}, {x.x}, {z.w(w)}, {dst.w(w)}'
        return self.add(Ins(text, 'ins', w, rd=_key(x) | _key(z), wr=_key(dst)))

    def vextracti(self, imm, z, dst):
        # dst: V (xmm) or Mem
        if isinstance(dst, Mem):
            return self._op('vextracti32x4', 'ext', 512, [z], dst, imm=imm)
        text = f'vextracti32x4 ${imm}, {z.z}, {dst.x}'
        return self.add(Ins(text, 'ext', 512, rd=_key(z), wr=_key(dst)))

    def mov(self, src, dst, w=128):
        mn = 'vmovdqa' if (w < 512 and src.i < 16 and dst.i < 16) else 'vmovdqa64'
        return self._op(mn, 'mov', w, [src], dst)

    def load(self, mem, dst, w=128, mask=None, zero=True):
        if mask is not None:
            mn = 'vmovdqu8' if mem.region not in ('state', 'stack') else 'vmovdqu64'
            return self._op(mn, 'load', w, [mem], dst, mask=mask, zero=zero)
        mn = 'vmovdqu' if (w < 512 and dst.i < 16) else 'vmovdqu64'
        return self._op(mn, 'load', w, [mem], dst)

    def bcast(self, mem, dst, mask=None, zero=False):
        return self._op('vbroadcasti32x4', 'load', 512, [mem], dst, mask=mask, zero=zero)

    def store(self, src, mem, w=128, mask=None, byte_mask=True):
        if mask is not None:
            mn = 'vmovdqu8' if byte_mask else 'vmovdqu64'
            return self._op(mn, 'store', w, [src], mem, mask=mask)
        mn = 'vmovdqu' if (w < 512 and src.i < 16) else 'vmovdqu64'
        return self._op(mn, 'store', w, [src], mem)

    def zero(self, dst, w=128):
        if dst.i < 16:
            return self.add(Ins(f'vpxor {dst.x}, {dst.x}, {dst.x}', 'alu', 128, wr=_key(dst)))
        return self.add(Ins(f'vpxorq {dst.x}, {dst.x}, {dst.x}', 'alu', 128, wr=_key(dst)))

    def text(self):
        self.flush()
        return '\n'.join(self.lines) + '\n'
