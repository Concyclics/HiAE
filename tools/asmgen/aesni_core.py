"""Straight-line code generation for the HiAE AES-NI kernel sets.

A Region is a basic block of 128-bit vector operations in SSA form. Values
carry a linear form over GF(2) (a set of opaque atoms plus a constant), so
the builder folds constants (including AES rounds of constants), cancels
repeated XOR terms and reuses equal temporaries. After building, memory
operands are folded into their consumers, then a cycle-driven list scheduler
orders the instructions with a per-core port/latency model and allocates
registers at the same time (a value that must live in a given register waits
until that register is free), and the emitter prints AT&T assembly.

Only the generator imports this module; it has no effect at run time.
"""

import itertools
import os
import sys

# --------------------------------------------------------------------------
# AES round (x86 AESENC with a zero round key), for constant folding.
# --------------------------------------------------------------------------


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _sbox():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    sb = []
    for a in range(256):
        x = inv[a]
        y = x
        for s in range(1, 5):
            y ^= ((x << s) | (x >> (8 - s))) & 0xFF
        sb.append(y ^ 0x63)
    return sb


SBOX = _sbox()


def aes_round(v):
    """AESENC(v, 0): SubBytes, ShiftRows, MixColumns on a 128-bit int (byte 0 = LSB)."""
    b = [(v >> (8 * i)) & 0xFF for i in range(16)]
    s = [SBOX[x] for x in b]
    t = [0] * 16
    for c in range(4):  # state[r][c] = byte[4c + r]; row r rotates left by r
        for r in range(4):
            t[4 * c + r] = s[4 * ((c + r) % 4) + r]
    o = [0] * 16
    for c in range(4):
        a = t[4 * c:4 * c + 4]
        for r in range(4):
            o[4 * c + r] = _gmul(a[r], 2) ^ _gmul(a[(r + 1) % 4], 3) ^ a[(r + 2) % 4] ^ a[(r + 3) % 4]
    return sum(x << (8 * i) for i, x in enumerate(o))


assert aes_round(0) == int("63" * 16, 16)

# --------------------------------------------------------------------------
# Machine models (scheduling heuristics)
# --------------------------------------------------------------------------


class Model:
    def __init__(self, name, width, ops, loads, stores, nregs, evex):
        self.name = name
        self.width = width    # instructions issued per cycle
        self.ops = ops        # class -> (latency, ports)
        self.loads = loads    # vector loads per cycle
        self.stores = stores  # vector stores per cycle
        self.nregs = nregs
        self.evex = evex      # xmm16-31 and vpternlogq for the non-AES operations

    def lat(self, cls):
        return self.ops[cls][0]

    def ports(self, cls):
        return self.ops[cls][1]


# Cascade Lake / Skylake-SP: AESENC only on port 0 (latency 4), vector ALU
# p0/p1/p5, shuffles p5, 2 loads + 1 store per cycle, 4 fused uops per cycle.
SKX = Model("skx", 4, {
    "aes": (4, ("p0",)), "xor": (1, ("p0", "p1", "p5")), "shuf": (1, ("p5",)),
    "mov": (0, ()), "zero": (0, ()), "ld": (5, ()), "st": (0, ()),
}, 2, 1, 32, True)

# Zen 3: AESENC FP0/FP1 (latency 4), vector ALU FP0-3, shuffles FP1/FP2,
# two 128-bit loads and one 128-bit store per cycle, 6 macro-ops per cycle.
ZEN3 = Model("zen3", 6, {
    "aes": (4, ("f0", "f1")), "xor": (1, ("f0", "f1", "f2", "f3")), "shuf": (1, ("f1", "f2")),
    "mov": (0, ()), "zero": (0, ()), "ld": (7, ()), "st": (0, ()),
}, 2, 1, 16, False)

# Unknown AES-NI + AVX core: 4-wide, one AES unit, 16 registers.
GENERIC = Model("generic", 4, {
    "aes": (4, ("p0",)), "xor": (1, ("p0", "p1", "p5")), "shuf": (1, ("p5",)),
    "mov": (0, ()), "zero": (0, ()), "ld": (5, ()), "st": (0, ()),
}, 2, 1, 16, False)

OPCLASS = {"aes": "aes", "xor": "xor", "xor3": "xor", "and": "xor", "rot": "shuf",
           "mov": "mov", "zero": "zero", "ld": "ld", "store": "st", "maskz": "xor"}

# --------------------------------------------------------------------------
# Values and regions
# --------------------------------------------------------------------------

ZERO_FORM = (frozenset(), 0)


def fxor(a, b):
    return (a[0] ^ b[0], a[1] ^ b[1])


class RegionError(Exception):
    pass


class Val:
    __slots__ = ("id", "op", "args", "form", "home", "addr", "after", "war", "name",
                 "cse_ok", "reg", "uses", "low", "fold", "ldval", "time", "preds", "succs",
                 "height", "remaining", "tied", "outregs", "prio", "blk", "phantom", "fpdom")

    def __init__(self, region, op, args=(), form=None, addr=None, name=""):
        self.id = len(region.vals)
        self.op = op
        self.args = list(args)
        self.form = form
        self.home = None    # register the value must be computed into (if possible)
        self.addr = addr    # memory address ('mem', 'ld', 'store')
        self.after = []     # stores that must precede this memory access
        self.war = []       # memory values whose readers must precede this store
        self.name = name
        self.cse_ok = True  # may be returned by hash-consing
        self.reg = None
        self.uses = []
        self.low = False
        self.fold = {}
        self.ldval = None
        self.time = None
        self.tied = None
        self.outregs = []
        self.prio = 0
        self.blk = region.cur_blk
        self.phantom = region.phantom
        self.fpdom = False
        region.vals.append(self)

    def __repr__(self):
        return f"v{self.id}:{self.op}{'/' + self.name if self.name else ''}"


class ConstPool:
    def __init__(self, prefix):
        self.prefix = prefix
        self.items = {}

    def ref(self, c):
        if c == 0 and 0 not in self.items:
            self.items[0] = f"{self.prefix}z"
        if c not in self.items:
            self.items[c] = f"{self.prefix}{len(self.items)}"
        return f"{self.items[c]}(%rip)"

    def emit(self):
        out = []
        for c, label in self.items.items():
            out.append("    .p2align 4")
            out.append(f"{label}:")
            bs = c.to_bytes(16, "little")
            out.append("    .byte " + ", ".join(f"0x{b:02x}" for b in bs))
        return out


class Region:
    def __init__(self, model, consts, name=""):
        self.model = model
        self.consts = consts
        self.name = name
        self.vals = []
        self.table = {}
        self.atoms = itertools.count(1)
        self.aes_atom = {}
        self.atom_vals = {}
        self.stores = []
        self.use_xor3 = model.evex
        self.aes_reuse = False
        self.zero_val = None
        self.cur_blk = 0
        self.phantom = False

    # ---------------- builders ----------------
    def _atom(self):
        return (frozenset([next(self.atoms)]), 0)

    def _new(self, op, args, form, name="", addr=None, register=True):
        v = Val(self, op, args, form, addr, name)
        if register and form is not None and form not in self.table:
            self.table[form] = v
        if form is not None:
            for a in form[0]:
                if a in self.atom_vals:
                    self.atom_vals[a].append(v)
        return v

    def live(self, reg, name=""):
        v = self._new("live", [], self._atom(), name)
        v.reg = reg
        v.home = reg
        v.cse_ok = False
        return v

    def mem(self, addr, name="", form=None, after=()):
        v = self._new("mem", [], form if form is not None else self._atom(), name, addr,
                      register=False)
        v.after = list(after)
        if v.form not in self.table or not self.table[v.form].cse_ok:
            self.table[v.form] = v
        return v

    def const(self, c):
        if c == 0:
            return self.zero()
        form = (frozenset(), c)
        v = self.table.get(form)
        if v is not None:
            return v
        v = self._new("mem", [], form, "const", self.consts.ref(c))
        return v

    def zero_mem(self):
        """A zero word in read-only memory (AES round-key operand without a register)."""
        v = self._new("mem", [], ZERO_FORM, "zero", self.consts.ref(0), register=False)
        v.cse_ok = False
        return v

    def zero(self):
        if self.zero_val is None:
            self.zero_val = self._new("zero", [], ZERO_FORM, "0")
        return self.zero_val

    def lookup(self, form):
        v = self.table.get(form)
        if v is not None and (v.cse_ok or v.op in ("mem", "zero")):
            return v
        return None

    def xor(self, *vals, late=()):
        """XOR of values (repeated terms cancel); operands in `late` go last."""
        terms = []
        for v in vals:
            if v.op == "zero":
                continue
            if v in terms:
                terms.remove(v)
            else:
                terms.append(v)
        if not terms:
            return self.zero()
        form = ZERO_FORM
        for v in terms:
            form = fxor(form, v.form)
        if not form[0]:
            return self.const(form[1])
        if len(terms) == 1:
            return terms[0]
        hit = self.lookup(form)
        if hit is not None:
            return hit
        early = [v for v in terms if v not in late]
        lates = [v for v in terms if v in late]
        if self.use_xor3:
            return self._tree3(early, lates)
        acc = None
        for v in early + lates:
            acc = v if acc is None else self._xor2(acc, v)
        return acc

    def _xor2(self, a, b):
        f = fxor(a.form, b.form)
        hit = self.lookup(f)
        if hit is not None:
            return hit
        if not f[0]:
            return self.const(f[1])
        return self._new("xor", [a, b], f)

    def _xor3(self, a, b, c):
        f = fxor(fxor(a.form, b.form), c.form)
        hit = self.lookup(f)
        if hit is not None:
            return hit
        nmem = sum(1 for x in (a, b, c) if x.op == "mem")
        if nmem >= 2:  # keep at most one memory operand per vpternlogq
            return self._xor2(self._xor2(a, b), c)
        return self._new("xor3", [a, b, c], f)

    def _tree3(self, early, lates):
        ops = list(early)
        rest = list(lates)
        if len(ops) == 2 and rest:
            acc = self._xor3(ops[0], ops[1], rest.pop(0))
            ops = []
        else:
            while len(ops) >= 3:
                ops = ops[3:] + [self._xor3(*ops[:3])]
            if len(ops) == 2:
                ops = [self._xor2(ops[0], ops[1])]
            acc = ops[0] if ops else rest.pop(0)
        while rest:
            if len(rest) >= 2:
                acc = self._xor3(acc, rest[0], rest[1])
                rest = rest[2:]
            else:
                acc = self._xor2(acc, rest.pop(0))
        return acc

    def aes(self, x, k):
        """AESENC(x, k) = A(x) ^ k."""
        if not x.form[0]:
            return self.xor(self.const(aes_round(x.form[1])), k)
        atom = self.aes_atom.get(x.form)
        fresh = atom is None
        if fresh:
            atom = next(self.atoms)
            self.aes_atom[x.form] = atom
            self.atom_vals[atom] = []
        form = fxor((frozenset([atom]), 0), k.form)
        hit = self.lookup(form)
        if hit is not None:
            return hit
        if not fresh and self.aes_reuse:
            best = self._derive(atom, form)
            if best is not None:
                return self.xor(*best)
        v = self._new("aes", [x, k], form)
        self.atom_vals[atom].append(v)
        return v

    def _derive(self, atom, form):
        """At most two XORs that turn an earlier value containing A(x) into form."""
        cands = [n for n in self.atom_vals[atom] if n.cse_ok]
        for n in cands:
            r = fxor(form, n.form)
            if not r[0]:
                return [n, self.const(r[1])] if r[1] else [n]
            h = self.lookup(r)
            if h is not None:
                return [n, h]
        pool = [m for m in self.table.values() if m.cse_ok or m.op == "mem"]
        for n in cands:
            r = fxor(form, n.form)
            for m in pool:
                if m is n:
                    continue
                h = self.lookup(fxor(r, m.form))
                if h is not None and h is not m and h is not n:
                    return [n, m, h]
        return None

    def rot(self, v):
        return self._new("rot", [v], self._atom(), "rotl40")

    def andm(self, v, m):
        return self._new("and", [v, m], self._atom(), "mask")

    def maskz(self, v):
        return self._new("maskz", [v], self._atom(), "maskz")

    def mov(self, v, reg):
        m = self._new("mov", [v], v.form, "copy", register=False)
        m.cse_ok = False
        m.home = reg
        return m

    def store(self, v, addr, war=(), after=()):
        s = Val(self, "store", [v], None, addr, "")
        s.war = list(war)
        s.after = list(after)
        self.stores.append(s)
        return s

    def pin(self, v, reg):
        """v computed into register reg (a load or copy if needed)."""
        if v.op == "mem":
            ld = self._new("ld", [v], v.form, "load", v.addr, register=False)
            ld.after = list(v.after)
            ld.cse_ok = False
            ld.home = reg
            return ld
        if v.op == "zero":
            z = self._new("zero", [], ZERO_FORM, "0", register=False)
            z.cse_ok = False
            z.home = reg
            return z
        if v.home is None and v.op != "live":
            v.home = reg
            v.cse_ok = False
            return v
        if v.home == reg:
            return v
        return self.mov(v, reg)


# --------------------------------------------------------------------------
# Lowering: operand folding, scheduling with register allocation, emission
# --------------------------------------------------------------------------


def lower(region, outs, regs, lowregs, temps, load_once=False, avoid=(), window=None,
          reserve=None, temp_window=None, order="height"):
    """Schedules a region.

    outs: list of (val, reg): values required in registers at the end.
    regs: all allocatable registers; lowregs: those usable by AES-NI.
    temps: preferred registers for temporaries (others are used when free).
    avoid: registers never used for temporaries (they hold values that live
           across the region without being region values).
    Returns assembly lines.
    """
    R = region
    m = R.model
    # 1. reachable values
    need = set()
    stack = [v for v, _ in outs] + [s for s in R.stores if not s.phantom]
    while stack:
        v = stack.pop()
        if v.id in need:
            continue
        need.add(v.id)
        stack.extend(v.args)
        stack.extend(v.after)
    vals = [v for v in R.vals if v.id in need]
    for v in vals:
        v.uses = []
    for v in vals:
        for i, a in enumerate(v.args):
            a.uses.append((v, i))
    insts = [v for v in vals if v.op not in ("live", "mem")]
    extra = []

    def need_ld(mv, blk=None):
        if mv.ldval is None:
            ld = Val(R, "ld", [mv], mv.form, mv.addr, "load")
            ld.blk = min([u.blk for u, _ in mv.uses] or [mv.blk])
            ld.after = list(mv.after)
            ld.uses = []
            ld.cse_ok = False
            mv.ldval = ld
            extra.append(ld)
        return mv.ldval

    def use_reg(v, i):
        mv = v.args[i]
        ld = need_ld(mv)
        v.args[i] = ld
        ld.uses.append((v, i))

    def foldable(mv):
        if load_once and mv.form[0] and sum(1 for u, _ in mv.uses if u.op != "ld") > 1:
            return False
        return True

    for v in insts:
        mi = [i for i, a in enumerate(v.args) if a.op == "mem"]
        if not mi or v.op == "ld":
            continue
        if v.op == "xor":
            if len(mi) == 2:
                use_reg(v, 0)
                if foldable(v.args[1]):
                    v.fold[1] = True
                else:
                    use_reg(v, 1)
            else:
                i = mi[0]
                if foldable(v.args[i]):
                    if i == 0:
                        v.args.reverse()
                    v.fold[1] = True
                else:
                    use_reg(v, i)
        elif v.op == "xor3":
            i = mi[-1]
            if foldable(v.args[i]):
                v.args.append(v.args.pop(i))
                v.fold[2] = True
                for j in (0, 1):
                    if v.args[j].op == "mem":
                        use_reg(v, j)
            else:
                for j in mi:
                    use_reg(v, j)
        elif v.op in ("aes", "and"):
            for i in mi:
                if i == 1 and foldable(v.args[1]):
                    v.fold[1] = True
                else:
                    use_reg(v, i)
        else:
            for i in mi:
                use_reg(v, i)
    for k, (v, r) in enumerate(outs):
        if v.op == "mem":
            outs[k] = (need_ld(v), r)
    insts += extra
    # AES operands pinned to registers AES-NI cannot address get a low copy
    lowset0 = set(lowregs)
    for v in list(insts):
        if v.op != "aes":
            continue
        for i in (0, 1):
            if i == 1 and v.fold.get(1):
                continue
            a = v.args[i]
            fixed = a.reg if a.op == "live" else a.home
            if fixed is not None and fixed not in lowset0:
                c = Val(R, "mov", [a], a.form, None, "lowcopy")
                c.cse_ok = False
                c.blk = v.blk
                c.uses = [(v, i)]
                a.uses = [(u, j) for u, j in a.uses if not (u is v and j == i)] + [(c, 0)]
                v.args[i] = c
                insts.append(c)
                extra.append(c)
    for v in vals + extra:
        v.prio = max([u.blk for u, i in v.uses if not u.fold.get(i)] or [v.blk])
    # 2. register classes
    for v in insts:
        if v.op == "aes":
            v.low = True
            v.args[0].low = True
            if not v.fold.get(1):
                v.args[1].low = True
    # 3. dependency graph
    ids = {v.id for v in insts}
    for v in insts:
        v.preds, v.succs = [], []

    def edge(p, s, lat):
        s.preds.append((p, lat))
        p.succs.append((s, lat))

    for v in insts:
        for i, a in enumerate(v.args):
            if a.id in ids:
                edge(a, v, m.lat(OPCLASS[a.op]))
            elif a.op == "mem":
                for s in a.after:
                    if s.id in ids:
                        edge(s, v, 0)
        for s in v.after:
            if s.id in ids:
                edge(s, v, 0)
        if v.op == "store":
            for mv in v.war:
                rd = [u for u, _ in mv.uses if u.id in ids and u is not v]
                if mv.ldval is not None and mv.ldval.id in ids:
                    rd.append(mv.ldval)
                for u in rd:
                    edge(u, v, 0)
    outset = {}
    for v, r in outs:
        outset.setdefault(v.id, []).append(r)
    # definitions pinned to the same register happen in block order
    pinq = {r: [] for r in regs}
    for v in insts:
        if v.home is not None and v.home in pinq:
            pinq[v.home].append(v)
    for r in pinq:
        pinq[r].sort(key=lambda v: (v.blk, v.id))
        q = pinq[r]
        for x, y in zip(q, q[1:]):
            edge(x, y, 0)
    order = _topo(insts)
    for v in reversed(order):
        h = m.lat(OPCLASS[v.op])
        for s, l in v.succs:
            h = max(h, l + s.height)
        v.height = h
    ph_roots = [s for s in R.stores if s.phantom]
    if ph_roots:
        _phantom_heights(R, insts, ph_roots, m)
    # 4. list scheduling with register allocation
    for v in R.vals:
        v.remaining = 0
    for v in insts:
        for i, a in enumerate(v.args):
            if not v.fold.get(i):
                a.remaining += 1
    occ = {r: None for r in regs}
    for v in vals:
        if v.op == "live" and (v.remaining or v.id in outset):
            if occ.get(v.reg) is not None:
                raise RegionError(f"{R.name}: two live-ins in xmm{v.reg}")
            occ[v.reg] = v
    lowset = set(lowregs)
    tempset = [r for r in temps if r not in avoid]
    others = [r for r in regs if r not in tempset and r not in avoid]
    npred = {v.id: len(v.preds) for v in insts}
    earliest = {v.id: 0 for v in insts}
    avail = [v for v in insts if not v.preds]
    done = set()
    left = len(insts)
    sched = []
    cycle = 0
    idle = 0
    relax = False
    window = 1000 if window is None else window
    reserve = reserve or 0
    pinpos = {r: 0 for r in regs}

    def next_pin(r):
        q = pinq.get(r, [])
        i = pinpos.get(r, 0)
        while i < len(q) and q[i].id in done:
            i += 1
        pinpos[r] = i
        return q[i] if i < len(q) else None

    def reaches(src, dst):
        """dst is a (transitive) successor of src."""
        seen = {src.id}
        stack = [src]
        while stack:
            n = stack.pop()
            for s, _ in n.succs:
                if s is dst:
                    return True
                if s.id not in seen and s.id not in done:
                    seen.add(s.id)
                    stack.append(s)
        return False

    def dying(o, v):
        return (o.remaining == 1 and o.id not in outset and o.reg is not None and
                occ.get(o.reg) is o and
                any(a is o and not v.fold.get(i) for i, a in enumerate(v.args)))

    def free_for(r, v):
        o = occ.get(r)
        return o is None or dying(o, v)

    def ok_class(v, r):
        return not v.low or r in lowset

    def borrow_cost(r, t):
        """None if temp t may not use r; else the ordering edges it needs."""
        n = next_pin(r)
        if n is None:
            return []
        if relax:
            return []
        need = []
        for u, i in t.uses:
            if u.fold.get(i) or u is n or u.id in done:
                continue
            if u.id not in ids:
                continue
            if reaches(n, u):
                return None
            if not reaches(u, n):
                need.append(u)
        return need

    def temp_reg(v):
        best = None
        for r in tempset + others:
            if not ok_class(v, r) or not free_for(r, v):
                continue
            need = borrow_cost(r, v)
            if need is None:
                continue
            n = next_pin(r)
            key = (0 if n is None and r in tempset else 1 if n is None else 2, len(need),
                   -(n.blk if n is not None else 0))
            if best is None or key < best[0]:
                best = (key, r, need)
        if best is None:
            return None, []
        return best[1], best[2]

    def pick(v):
        """(register, tied operand, ordering edges) for v's result, or None."""
        outs_r = outset.get(v.id, [])
        if v.op == "xor3":
            dy = [a for i, a in enumerate(v.args) if not v.fold.get(i) and dying(a, v)
                  and ok_class(v, a.reg)]
            if v.home is not None:
                for a in dy:
                    if a.reg == v.home:
                        return v.home, a, []
                if occ.get(v.home) is None:
                    return v.home, v.args[0], []
                if not relax:
                    return None
            for r in outs_r:
                for a in dy:
                    if a.reg == r:
                        return r, a, []
            for a in dy:
                need = borrow_cost(a.reg, v)
                if need is not None:
                    return a.reg, a, need
            r, need = temp_reg(v)
            return (r, v.args[0], need) if r is not None else None
        if v.home is not None:
            if free_for(v.home, v):
                return v.home, None, []
            o = occ.get(v.home)
            if not relax and not (o is not None and o.id in outset):
                return None
        for r in outs_r:
            if free_for(r, v) and ok_class(v, r):
                return r, None, []
        r, need = temp_reg(v)
        return (r, None, need) if r is not None else None

    while left:
        used_ports = set()
        slots = m.width
        nld = nst = 0
        progress = False
        if order == "program":
            avail.sort(key=lambda v: (v.blk, v.id))
        elif order == "chain":
            avail.sort(key=lambda v: (-(v.height + 8 * (v.op == "aes" and v.home is None)), v.id))
        else:
            avail.sort(key=lambda v: (-v.height, v.id))
        minblk = min((v.blk for v in insts if v.id not in done), default=0)
        minb = int(minblk)
        for v in list(avail):
            if slots == 0:
                break
            if v not in avail or earliest[v.id] > cycle:
                continue
            if not relax:
                if v.blk > minblk + window:
                    continue
                if (temp_window is not None and v.home is None and v.op != "store"
                        and int(v.blk) > minb + temp_window and v.id not in outset):
                    continue
            cls = OPCLASS[v.op]
            port = None
            ps = m.ports(cls)
            if ps:
                port = next((p for p in ps if p not in used_ports), None)
                if port is None:
                    continue
            lds = len(v.fold) + (1 if v.op == "ld" else 0)
            if nld + lds > m.loads or (v.op == "store" and nst >= m.stores):
                continue
            reg = tied = None
            need = []
            if v.op != "store":
                if reserve and v.home is None and not relax and v.id not in outset:
                    frees = any(dying(a, v) for i, a in enumerate(v.args) if not v.fold.get(i))
                    if not frees:
                        nfree = sum(1 for r in regs if occ.get(r) is None and r not in avoid
                                    and next_pin(r) is None)
                        nfree += sum(1 for r in regs if occ.get(r) is None and r not in avoid
                                     and next_pin(r) is not None and next_pin(r).blk > v.prio)
                        if nfree <= reserve:
                            continue
                p = pick(v)
                if p is None:
                    continue
                reg, tied, need = p
            # commit
            avail.remove(v)
            done.add(v.id)
            left -= 1
            if port:
                used_ports.add(port)
            slots -= 1
            nld += lds
            nst += v.op == "store"
            v.time = cycle
            sched.append(v)
            progress = True
            if need:
                n = next_pin(reg)
                for u in need:
                    edge(u, n, 0)
                    npred[n.id] += 1
                    if n in avail:
                        avail.remove(n)
            for i, a in enumerate(v.args):
                if v.fold.get(i):
                    continue
                a.remaining -= 1
                if a.remaining == 0 and a.id not in outset and a.reg is not None \
                        and occ.get(a.reg) is a:
                    occ[a.reg] = None
            if reg is not None:
                v.reg = reg
                v.tied = tied
                occ[reg] = v
                if v.remaining == 0 and v.id not in outset:
                    occ[reg] = None
            for s, l in v.succs:
                npred[s.id] -= 1
                earliest[s.id] = max(earliest[s.id], cycle + l)
                if npred[s.id] == 0:
                    avail.append(s)
        cycle += 1
        if progress:
            idle = 0
        else:
            idle += 1
            if idle > 40:
                if os.environ.get("AESNI_DEBUG") and not relax:
                    print(f"STALL {R.name} cycle {cycle}", file=sys.stderr)
                    for v in sched[-30:]:
                        print("  ", v.time, v, v.blk, "r", v.reg, "h", v.home,
                              [(a, a.reg) for a in v.args], file=sys.stderr)
                    for v in avail:
                        print("  avail", v, v.blk, "h", v.home, "prio", v.prio,
                              [(a, a.reg) for a in v.args], file=sys.stderr)
                    print("  occ", occ, file=sys.stderr)
                if relax:
                    raise RegionError(f"{R.name}: deadlock, avail={avail[:6]} occ={occ}")
                relax = True
                idle = 0
    lines = []
    for v in sched:
        lines.extend(_emit(v))
    # 5. outputs into their registers
    moves = []
    for v, r in outs:
        if v.reg is None:
            raise RegionError(f"{R.name}: output {v} has no register")
        moves.append((v.reg, r))
    mv = parallel_move(moves, [r for r in regs if r not in avoid])
    lines.extend(move_lines(mv))
    R.cycles = cycle
    R.nmoves = len(mv)
    R.relaxed = relax
    return lines


def _phantom_heights(R, insts, roots, m):
    """Raise heights by the critical paths through the phantom continuation."""
    need = {}
    stack = list(roots)
    ph = []
    while stack:
        v = stack.pop()
        if v.id in need:
            continue
        need[v.id] = v
        if v.phantom:
            ph.append(v)
            stack.extend(a for a in v.args)
            stack.extend(v.after)
    real = {v.id for v in insts}
    succ = {}
    for v in ph:
        for a in v.args:
            src = a.ldval if (a.op == "mem" and a.ldval is not None and a.ldval.id in real) else a
            succ.setdefault(src.id, []).append((v, m.lat(OPCLASS[src.op]) if src.op in OPCLASS else 0))
    memo = {}

    def h(v):
        if v.id in memo:
            return memo[v.id]
        memo[v.id] = 0
        best = m.lat(OPCLASS[v.op]) if v.op in OPCLASS else 0
        for s, l in succ.get(v.id, []):
            best = max(best, l + h(s))
        memo[v.id] = best
        return best

    import sys as _s
    _s.setrecursionlimit(100000)
    ext = {}
    for v in insts:
        if v.id in succ:
            ext[v.id] = h(v)
    # propagate through the real graph (reverse topological order)
    for v in reversed(_topo(insts)):
        best = max(v.height, ext.get(v.id, 0))
        for s, l in v.succs:
            best = max(best, l + s.height)
        v.height = best


def _topo(insts):
    seen = set()
    out = []
    for v in insts:
        if v.id in seen:
            continue
        stack = [(v, 0)]
        while stack:
            n, i = stack.pop()
            if i == 0:
                if n.id in seen:
                    continue
                seen.add(n.id)
            if i < len(n.preds):
                stack.append((n, i + 1))
                p = n.preds[i][0]
                if p.id not in seen:
                    stack.append((p, 0))
            else:
                out.append(n)
    return out


def parallel_move(moves, regs):
    """(src, dst) register copies executed as if simultaneously; a register that is
    neither a pending source nor a destination breaks cycles."""
    pending = {}
    for s, d in moves:
        if s != d:
            if d in pending and pending[d] != s:
                raise RegionError("conflicting moves")
            pending[d] = s
    out = []
    alldst = {d for _, d in moves}
    while pending:
        srcs = set(pending.values())
        ready = [d for d in pending if d not in srcs]
        if ready:
            d = ready[0]
            out.append((pending.pop(d), d))
            continue
        scratch = next((r for r in regs if r not in alldst and r not in srcs), None)
        if scratch is None:
            raise RegionError("no scratch register for a move cycle")
        d, s = next(iter(pending.items()))
        out.append((s, scratch))
        pending = {dd: (scratch if ss == s else ss) for dd, ss in pending.items()}
    return out


def _x(r):
    return f"%xmm{r}"


def _hi(*regs):
    return any(r is not None and r >= 16 for r in regs)


def _src(v, i):
    a = v.args[i]
    return a.addr if v.fold.get(i) else _x(a.reg)


def _emit(v):
    op, d = v.op, v.reg
    if op == "xor":
        a = v.args[0]
        rb = None if v.fold.get(1) else v.args[1].reg
        mn = "vpxorq" if _hi(d, a.reg, rb) else "vpxor"
        if v.fpdom:  # FP-domain XOR: shorter bypass into AESENC on Skylake-SP
            mn = "vxorps"
        return [f"    {mn} {_src(v, 1)}, {_x(a.reg)}, {_x(d)}"]
    if op == "xor3":
        t = v.tied if v.tied is not None else v.args[0]
        rest = [i for i in range(3) if v.args[i] is not t]
        out = []
        if t.reg != d:
            out.append(f"    vmovdqa64 {_x(t.reg)}, {_x(d)}")
        i2, i3 = rest
        if v.fold.get(i2):
            i2, i3 = i3, i2
        return out + [f"    vpternlogq $0x96, {_src(v, i3)}, {_x(v.args[i2].reg)}, {_x(d)}"]
    if op == "aes":
        return [f"    vaesenc {_src(v, 1)}, {_x(v.args[0].reg)}, {_x(d)}"]
    if op == "rot":
        s = v.args[0].reg
        return [f"    vpalignr $11, {_x(s)}, {_x(s)}, {_x(d)}"]
    if op == "and":
        a = v.args[0]
        rb = None if v.fold.get(1) else v.args[1].reg
        mn = "vpandq" if _hi(d, a.reg, rb) else "vpand"
        return [f"    {mn} {_src(v, 1)}, {_x(a.reg)}, {_x(d)}"]
    if op == "maskz":
        return [f"    vmovdqu8 {_x(v.args[0].reg)}, {_x(d)}{{%k1}}{{z}}"]
    if op == "mov":
        s = v.args[0].reg
        if s == d:
            return []
        return [f"    {'vmovdqa64' if _hi(s, d) else 'vmovdqa'} {_x(s)}, {_x(d)}"]
    if op == "zero":
        return [f"    {'vpxorq' if _hi(d) else 'vpxor'} {_x(d)}, {_x(d)}, {_x(d)}"]
    if op == "ld":
        return [f"    {'vmovdqu64' if _hi(d) else 'vmovdqu'} {v.addr}, {_x(d)}"]
    if op == "store":
        s = v.args[0].reg
        return [f"    {'vmovdqu64' if _hi(s) else 'vmovdqu'} {_x(s)}, {v.addr}"]
    raise ValueError(op)


def move_lines(copies):
    return [f"    {'vmovdqa64' if _hi(s, d) else 'vmovdqa'} {_x(s)}, {_x(d)}" for s, d in copies]
