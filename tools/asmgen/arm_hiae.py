"""
HiAE AArch64 kernel-set generator core (ARM SHA3 / ARM NEON backends).

State representation
--------------------
Block j (absolute index) processes state words S[i] = slot j+i. Every block
boundary uses the same register layout ("uniform representation"), so a
block's code depends only on its rotation j mod 16 (slot registers) and
j mod 8 (chain registers):

  s[k mod 16]  (v0..v15)   slot k for k = j..j+2:  Wf(k)  (all injections done)
                           slot k for k = j+3..j+12: tv(k-16) = S0'(k-16) ^ M(k-13)
                                                   (S13 injection done, S3 pending)
  g[k mod 8]   (v16..v23)  G(k) = A(S0'(k-3)) for k = j-3..j-1 and
                           T(k) = A(S0 ^ S1) ^ M  in g[(k+3) mod 8];
                           slot k+16 = S0'(k) = G(k) ^ T(k) for k = j-3..j-1.

Block j (absorb of X):     A    = AESE/AESMC(s[j], s[j+1])        -> s[j]
                           T(j) = A ^ X                           -> g[j+3]
                           tv(j-3) = G(j-3) ^ T(j-3) ^ X           -> s[j+13]
                           G(j) = AESE/AESMC(T(j-3), G(j-3))      -> g[j]
                           Wf(j+3) = s[j+3] ^ X                   -> s[j+3]
AESE adds its two operands, so A(S13) ^ T needs no zero key and the S0'
recurrence is a single fused AES pair (G(j+3) = A(G(j) ^ T(j))).
Encryption adds C = T ^ ROTL40(s[j+9]) (EXT #11); decryption computes
K = C ^ ROTL40(s[j+9]) (= T), M = A ^ K.

Loops are "rotating": 16 block bodies in groups of one or two blocks, an
exit check before every group, entry at any rotation (an odd rotation first
runs one single block), so bulk processing, 1..15-block tails and phase
changes in the fused functions need no register moves. The exit at rotation
r handles the exact-length partial block and stores the canonical state or
jumps to the next phase's entry for rotation r.

Per-core options (Core): EOR3 or two EORs; static scheduling for in-order
dual issue (a55_schedule, model measured on a Cortex-A55); 64-bit loads +
INS or 128-bit LDP; paired LDP/STP per group; the "chain" decryption
(blk_dec_chain) and the folded absorption (blk_absorb_fold).
"""

import os

# --------------------------------------------------------------------------
# AES round with an all-zero key (for constants)
# --------------------------------------------------------------------------


def _sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ \
            ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _sbox()


def _xt(b):
    return ((b << 1) ^ (0x1B if b & 0x80 else 0)) & 0xFF


def aes_round(x):
    """SubBytes, ShiftRows, MixColumns (AESE with zero key, then AESMC)."""
    s = [SBOX[b] for b in x]
    s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major)
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        out += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
    return bytes(out)


C0 = bytes.fromhex('3243f6a8885a308d313198a2e0370734')
C1 = bytes.fromhex('4a4093822299f31d0082efa98ec4e6c8')
C01 = bytes(a ^ b for a, b in zip(C0, C1))
A_ZERO = aes_round(bytes(16))
A_C01 = aes_round(C01)


# --------------------------------------------------------------------------
# registers
# --------------------------------------------------------------------------

def S(k):
    return k % 16


def G(k):
    return 16 + k % 8


# temporaries of one block; two blocks of a pair use separate sets
TMP0 = dict(vin=24, vt=31, vr=25, vu=27)   # vr also receives the output (C or M)
TMP1 = dict(vin=28, vt=29, vr=30, vu=26)
VK0 = 28      # K0 (initialization)
VK1 = 29      # K1 (initialization)
VL = 28       # length block (finalization)
VACC = 29     # tag accumulator (finalization)
VP = 30       # partial block (ldpart)
VOUT = 26     # output of a partial block (stpart)
VMASK = 31    # partial-decryption mask
VSTT = (24, 25, 26)  # temporaries of the state store


def q(r):
    return f'v{r}.16b'


# --------------------------------------------------------------------------
# operations (one or two instructions) with scheduling information
# --------------------------------------------------------------------------

class Op:
    """kind: aes (fused pair), q (128-bit vector op), ldd (64-bit vector load),
    ldq (128-bit load), st (store), int (integer), br (branch).
    ccls: consumer class for the in-order model ('e': EOR/store-like operand read,
    'l': EXT/AES/INS-like)."""
    __slots__ = ('lines', 'kind', 'dst', 'src', 'ccls', 'barrier', 'idx', 'mem', 'occ')

    def __init__(self, lines, kind, dst=(), src=(), ccls='e', barrier=False, mem=None, occ=None):
        self.lines = lines if isinstance(lines, list) else [lines]
        self.kind = kind
        self.dst = tuple(dst)
        self.src = tuple(src)
        self.ccls = ccls
        self.barrier = barrier
        self.mem = mem
        self.idx = 0
        self.occ = occ if occ is not None else (2 if kind == 'ldq' else 1)


def v(r):
    return f'v{r}'


def op_aes(d, n):
    return Op([f'aese {q(d)}, {q(n)}', f'aesmc {q(d)}, {q(d)}'], 'aes', [v(d)], [v(d), v(n)], 'l')


def op_eor(d, a, b):
    return Op(f'eor {q(d)}, {q(a)}, {q(b)}', 'q', [v(d)], [v(a), v(b)], 'e')


def op_and(d, a, b):
    return Op(f'and {q(d)}, {q(a)}, {q(b)}', 'q', [v(d)], [v(a), v(b)], 'e')


def op_eor3(d, a, b, c):
    return Op(f'eor3 {q(d)}, {q(a)}, {q(b)}, {q(c)}', 'q', [v(d)], [v(a), v(b), v(c)], 'e')


def op_ext(d, a):
    return Op(f'ext {q(d)}, {q(a)}, {q(a)}, #11', 'q', [v(d)], [v(a)], 'l')


def op_mov(d, a):
    return Op(f'mov {q(d)}, {q(a)}', 'q', [v(d)], [v(a)], 'l')


def op_ins_hi(d, a):
    return Op(f'mov v{d}.d[1], v{a}.d[0]', 'q', [v(d)], [v(d), v(a)], 'l')


def op_ldq(d, base, off):
    return Op(f'ldr q{d}, [{base}, #{off}]', 'ldq', [v(d)], [base], mem='ld')


def op_ldd(d, base, off):
    return Op(f'ldr d{d}, [{base}, #{off}]', 'ldd', [v(d)], [base], mem='ld')


def op_stq(r, base, off):
    return Op(f'str q{r}, [{base}, #{off}]', 'st', [], [v(r), base], mem='st')


def op_int(line, dst=(), src=()):
    return Op(line, 'int', dst, src)


def op_br(line, src=('nzcv',)):
    return Op(line, 'br', [], src, barrier=True)


def eor3_ops(core, d, a, b, c, pre=None):
    """d = a ^ b ^ c. Without EOR3 the a ^ b part goes first (it is usually
    available early)."""
    if core.eor3:
        return [op_eor3(d, a, b, c)]
    t = TMP0['vu'] if pre is None else pre
    return [op_eor(t, a, b), op_eor(d, t, c)]


# --------------------------------------------------------------------------
# in-order dual-issue model (Cortex-A55), measured on the RK3568
# --------------------------------------------------------------------------

SLOT1_KINDS = ('int', 'ldd', 'br')


def a55_dist(p, c):
    """Minimum issue distance from producer op p to consumer op c (RAW)."""
    if p.kind in ('q', 'aes'):
        if c.kind == 'st':
            return 1
        return 1 if c.ccls == 'e' else 2
    if p.kind == 'ldd':
        if c.kind == 'aes':
            return 4
        return 2 if c.ccls == 'e' else 3
    if p.kind == 'ldq':
        return (3 if c.ccls == 'e' else 4) + p.occ - 2
    if p.kind == 'int':
        return 1
    return 1


def deps(ops):
    """preds[i] = list of (j, kind) with kind 'raw', 'war', 'waw', 'ord'."""
    preds = [[] for _ in ops]
    last_w = {}
    reads = {}
    last_barrier = None
    last_mem = []
    for i, o in enumerate(ops):
        for r in o.src:
            if r in last_w:
                preds[i].append((last_w[r], 'raw'))
        for r in o.dst:
            for j in reads.get(r, []):
                if j != i:
                    preds[i].append((j, 'war'))
            if r in last_w:
                preds[i].append((last_w[r], 'waw'))
        if last_barrier is not None:
            preds[i].append((last_barrier, 'ord'))
        if o.barrier:
            for j in range(i):
                preds[i].append((j, 'ord'))
            last_barrier = i
        if o.mem == 'st':
            for j in last_mem:
                preds[i].append((j, 'ord'))
        if o.mem is not None:
            last_mem.append(i)
        for r in o.src:
            reads.setdefault(r, []).append(i)
        for r in o.dst:
            last_w[r] = i
            reads[r] = []
    return preds


def a55_simulate(ops, start_free=False):
    """Cycle count of an in-order issue of ops (list) under the A55 model."""
    ready = {}
    cyc = 0
    slot = 0
    issue = []
    last_kind = None
    for o in ops:
        t = 0
        for r in o.src:
            if r in ready:
                p, pc = ready[r]
                t = max(t, pc + a55_dist(p, o))
        # try slot 1 of the current cycle
        if slot == 1 and o.kind in SLOT1_KINDS and t <= cyc and last_kind not in ('ldq', 'aes') \
                and not (o.kind == 'ldd' and last_kind in ('ldd', 'ldq')) \
                and not (o.kind == 'br' and last_kind == 'br'):
            ic = cyc
            slot = 2
        else:
            ic = max(cyc + (1 if slot else 0), t)
            slot = 1
            if o.kind == 'aes':
                slot = 2
        cyc = ic
        last_kind = o.kind
        issue.append(ic)
        for r in o.dst:
            ready[r] = (o, ic)
        if o.occ > 1:
            cyc = ic + o.occ - 1
            slot = 2
    return (cyc + 1) if ops else 0, issue


def a55_schedule(ops, tries=96, prefer_slot0=True):
    """List-schedules a straight-line op sequence for the in-order model.
    Barriers (branches) stay in place relative to everything."""
    import random
    n = len(ops)
    preds = deps(ops)
    succ = [[] for _ in ops]
    for i, ps in enumerate(preds):
        for j, k in ps:
            succ[j].append((i, k))
    # critical path length (latency-weighted)
    prio = [0] * n
    for i in range(n - 1, -1, -1):
        best = 0
        for s, k in succ[i]:
            d = a55_dist(ops[i], ops[s]) if k == 'raw' else 0
            best = max(best, prio[s] + d)
        prio[i] = best + 1
    best_order, best_cyc = list(range(n)), a55_simulate(ops)[0]
    rng = random.Random(12345)
    for trial in range(tries):
        noise = [rng.random() * (0.0 if trial < 2 else 1.5) for _ in range(n)]
        done = [False] * n
        order = []
        ready_t = {}
        cyc = 0
        slot = 0
        last = None
        while len(order) < n:
            cand = []
            for i in range(n):
                if done[i]:
                    continue
                ok = True
                t = 0
                for j, k in preds[i]:
                    if not done[j]:
                        ok = False
                        break
                    if k == 'raw':
                        t = max(t, ready_t[j] + a55_dist(ops[j], ops[i]))
                if ok:
                    cand.append((i, t))
            # slot 1 candidates in the current cycle
            pick = None
            if slot == 1 and last is not None and ops[last].kind not in ('ldq', 'aes'):
                s1 = [(i, t) for i, t in cand if ops[i].kind in SLOT1_KINDS and t <= cyc and
                      not (ops[i].kind == 'ldd' and ops[last].kind in ('ldd', 'ldq')) and
                      not (ops[i].kind == 'br' and ops[last].kind == 'br')]
                if s1:
                    pick = max(s1, key=lambda it: (prio[it[0]] + noise[it[0]], -it[0]))
                    ic = cyc
                    slot = 2
            if pick is None:
                nc = cyc + (1 if slot else 0)
                tmin = min(t for i, t in cand)
                nc = max(nc, min(tmin, nc) if tmin <= nc else nc)
                now = [(i, t) for i, t in cand if t <= nc]
                if not now:
                    nc = tmin
                    now = [(i, t) for i, t in cand if t <= nc]
                if prefer_slot0 and trial % 2 == 0:
                    s0 = [(i, t) for i, t in now if ops[i].kind not in SLOT1_KINDS]
                    if s0:
                        now = s0
                pick = max(now, key=lambda it: (prio[it[0]] + noise[it[0]], -it[0]))
                ic = nc
                slot = 2 if ops[pick[0]].kind == 'aes' else 1
            i = pick[0]
            done[i] = True
            order.append(i)
            ready_t[i] = ic
            cyc = ic
            if ops[i].occ > 1:
                cyc = ic + ops[i].occ - 1
                slot = 2
            last = i
        c = a55_simulate([ops[i] for i in order])[0]
        if c < best_cyc:
            best_cyc, best_order = c, order
    return [ops[i] for i in best_order]


# --------------------------------------------------------------------------
# block bodies
# --------------------------------------------------------------------------

class Core:
    def __init__(self, name, ident, eor3, inorder, group=1, pair_ldst=False, wf_eor3=True,
                 dec_variant='plain', fold_absorb=False, dloads=None,
                 families='HIAE_KFAM_ARM_SHA3', features='HIAE_FEAT_NEON_SHA3', doc=''):
        self.name = name          # e.g. "arm-apple-m4"
        self.ident = ident        # e.g. "arm_apple_m4"
        self.eor3 = eor3
        self.inorder = inorder    # static scheduling for in-order dual issue (A55 model)
        self.dloads = inorder if dloads is None else dloads  # 64-bit loads + INS
        self.group = group        # blocks per exit check in absorb/enc/dec loops (1 or 2)
        self.pair_ldst = pair_ldst  # LDP/STP for the two blocks of a group
        self.wf_eor3 = wf_eor3    # dec: Wf(j+3) = EOR3(tv, H, K) (short chain)
        self.dec_variant = dec_variant  # 'plain' or 'chain' (see blk_dec_chain)
        self.fold_absorb = fold_absorb  # absorb loop with folded S13+S3 injections
        self.families = families
        self.features = features
        self.doc = doc


def load_ops(core, inp, tmp):
    """inp: ('mem', base, off) or ('reg', r). Returns (ops, reg)."""
    if inp[0] == 'reg':
        return [], inp[1]
    _, base, off = inp
    vin = tmp['vin']
    if core.dloads:
        return [op_ldd(vin, base, off), op_ldd(tmp['vt'], base, off + 8),
                op_ins_hi(vin, tmp['vt'])], vin
    return [op_ldq(vin, base, off)], vin


def blk_absorb(core, j, inp, kind='absorb', key=None, tmp=TMP0):
    """Absorb block. kind: 'absorb' (generic), 'init' (block j of the
    initialization, key = register of X), 'fin_a' / 'fin_b' / 'fin_c'
    (finalization with the length block in VL)."""
    ops = []
    if kind == 'absorb':
        lo, x = load_ops(core, inp, tmp)
        ops += lo
    else:
        x = key
    sj = S(j)
    if not (kind == 'init' and j == 1):
        ops.append(op_aes(sj, S(j + 1)))
        a = sj
    else:
        a = S(0)  # A(S1 ^ S2) of block 1 equals A(S0 ^ S1) of block 0 (both C0 ^ K0)
    ops.append(op_eor(G(j + 3), a, x))
    if kind == 'absorb':
        ops += eor3_ops(core, S(j + 13), G(j - 3), G(j), x, pre=tmp['vu'])
        ops.append(op_aes(G(j), G(j - 3)))
        ops.append(op_eor(S(j + 3), S(j + 3), x))
    elif kind == 'init':
        if j >= 3:
            if j >= 22:
                ops += eor3_ops(core, S(j + 13), G(j - 3), G(j), x, pre=tmp['vu'])
            else:
                ops.append(op_eor(S(j + 13), G(j - 3), G(j)))
            ops.append(op_aes(G(j), G(j - 3)))
        # S3 injections of the initial words are folded into the setup
    elif kind in ('fin_a', 'fin_b'):
        ops.append(op_eor(S(j + 13), G(j - 3), G(j)))
        ops.append(op_aes(G(j), G(j - 3)))
        if kind == 'fin_a':
            ops.append(op_eor(S(j + 3), S(j + 3), x))
    elif kind == 'fin_c':
        ops += eor3_ops(core, VACC, VACC, G(j - 3), G(j), pre=tmp['vu'])
        ops.append(op_aes(G(j), G(j - 3)))
    return ops


def blk_enc(core, j, inp, out, tmp=TMP0, vout=None):
    """out: ('mem', base, off) or None. The ciphertext block ends in
    vout (default tmp['vr'])."""
    ops = []
    lo, m = load_ops(core, inp, tmp)
    ops += lo
    vr = tmp['vr']
    vout = vr if vout is None else vout
    ops.append(op_aes(S(j), S(j + 1)))
    ops.append(op_ext(vr, S(j + 9)))
    ops.append(op_eor(G(j + 3), S(j), m))
    ops.append(op_eor(vout, G(j + 3), vr))
    if out is not None:
        ops.append(op_stq(vout, out[1], out[2]))
    ops += eor3_ops(core, S(j + 13), G(j - 3), G(j), m, pre=tmp['vu'])
    ops.append(op_aes(G(j), G(j - 3)))
    ops.append(op_eor(S(j + 3), S(j + 3), m))
    return ops


def blk_dec(core, j, inp, out, tmp=TMP0):
    ops = []
    lo, c = load_ops(core, inp, tmp)
    ops += lo
    vr = tmp['vr']
    k = G(j + 3)
    h = S(j)
    ops.append(op_ext(vr, S(j + 9)))
    ops.append(op_eor(k, c, vr))
    ops.append(op_aes(S(j), S(j + 1)))
    ops.append(op_eor(vr, h, k))               # M (output)
    if out is not None:
        ops.append(op_stq(vr, out[1], out[2]))
    ops += eor3_ops(core, S(j + 13), G(j - 3), G(j), vr, pre=tmp['vu'])
    ops.append(op_aes(G(j), G(j - 3)))
    if core.eor3 and core.wf_eor3:
        ops.append(op_eor3(S(j + 3), S(j + 3), h, k))
    else:
        ops.append(op_eor(S(j + 3), S(j + 3), vr))
    return ops


def blk_dec_partial(core, j):
    """Final partial ciphertext block in VP: M = C ^ ROTL40(S9) ^ A(S0 ^ S1),
    output M (VOUT), absorb M with the unused bytes cleared (mask in VMASK)."""
    vr = TMP0['vr']
    ops = [op_ext(vr, S(j + 9)), op_aes(S(j), S(j + 1))]
    ops += eor3_ops(core, VOUT, VP, vr, S(j), pre=TMP0['vu'])
    ops.append(op_and(VP, VOUT, VMASK))
    ops.append(op_eor(G(j + 3), S(j), VP))
    ops += eor3_ops(core, S(j + 13), G(j - 3), G(j), VP, pre=TMP0['vu'])
    ops.append(op_aes(G(j), G(j - 3)))
    ops.append(op_eor(S(j + 3), S(j + 3), VP))
    return ops


# Decryption with the AES recurrence on a single fused pair ("chain" variant).
# The S3 injection is never materialized: slots j..j+12 hold tv(k-16), and
#   A(Wf(j) ^ Wf(j+1)) = A(X(j) ^ H(j-2)),  H(i) = A(Wf(i) ^ Wf(i+1)),
#   X(j) = tv(j-16) ^ tv(j-15) ^ K(j-3) ^ K(j-2) ^ H(j-3),
# so H(j-2) -> H(j) is one AES pair (H(j-3) -> H(j) adds one EOR3). The
# boundary carries H(j-3..j-1) in HREG; Wf(j+i) = tv ^ H(j-3+i) ^ K(j-3+i).
TMPC = (dict(vin=24, vr=25), dict(vin=26, vr=27))
HREG = (28, 29, 30, 31)


def Hr(j):
    return HREG[j % 4]


def blk_dec_chain(core, j, inp, out, tmp):
    ops = []
    lo, c = load_ops(core, inp, tmp)
    ops += lo
    vin, vr = tmp['vin'], tmp['vr']
    ops.append(op_ext(vr, S(j + 9)))
    ops.append(op_eor(G(j + 3), c, vr))                    # K(j)
    ops.append(op_eor3(vin, S(j), S(j + 1), G(j)))         # P = tv ^ tv ^ K(j-3)
    ops.append(op_eor3(Hr(j), vin, Hr(j - 3), G(j + 1)))   # X(j) (+ H(j-3), K(j-2))
    ops.append(op_aes(Hr(j), Hr(j - 2)))                   # H(j)
    ops.append(op_eor(vr, Hr(j), G(j + 3)))                # M(j)
    if out is not None:
        ops.append(op_stq(vr, out[1], out[2]))
    ops.append(op_eor3(S(j + 13), G(j - 3), G(j), vr))     # tv(j-3)
    ops.append(op_aes(G(j), G(j - 3)))                     # G(j)
    return ops


def chain_to_uniform(j):
    return [op_eor3(S(j + i), S(j + i), Hr(j - 3 + i), G(j + i)) for i in range(3)]


def chain_from_uniform(r):
    ops = []
    for i in range(3):
        ops.append(op_eor(Hr(r - 3 + i), S(r + i), G(r + i)))
        ops.append(Op(f'movi v{S(r + i)}.2d, #0', 'q', [v(S(r + i))], [], 'e'))
    return ops


def is_chain(core, mode):
    return mode == 'dec' and core.dec_variant == 'chain'


# Absorption with folded injections ("absorbf"). Slot j+13 receives its S13
# injection X(j) and, ahead of time, its S3 injection X(j+10):
#   S(j+13) = G(j-3) ^ T(j-3) ^ (X(j) ^ X(j+10)),
# with X(j) ^ X(j+10) computed in general-purpose registers and passed through
# the stack, so that a block needs 4 vector operations instead of 5. Inside
# the loop slots j..j+12 are final words; fold_convert() moves between this
# form and the uniform one (S(k+3+i) ^= X(k+i), i = 0..9), which requires ten
# more data blocks, so the loop stops ten blocks before the end.
GFOLD = (('x12', 'x13', 'x14', 'x15'), ('x19', 'x20', 'x21', 'x22'))
FOLD_SLOT = 112
FOLD_MIN = 32


def blk_absorb_fold(core, j, b, x):
    g0, g1, g2, g3 = GFOLD[b]
    slot = FOLD_SLOT + 16 * b
    vmm = (TMP0, TMP1)[b]['vr']
    return [
        Op(f'ldp {g0}, {g1}, [x8, #{16 * j}]', 'int', [g0, g1], ['x8'], mem='ld'),
        Op(f'ldp {g2}, {g3}, [x8, #{16 * (j + 10)}]', 'int', [g2, g3], ['x8'], mem='ld'),
        Op(f'eor {g0}, {g0}, {g2}', 'int', [g0], [g0, g2]),
        Op(f'eor {g1}, {g1}, {g3}', 'int', [g1], [g1, g3]),
        Op(f'stp {g0}, {g1}, [sp, #{slot}]', 'int', [f'm{slot}'], [g0, g1], mem='st'),
        Op(f'ldr q{vmm}, [sp, #{slot}]', 'ldq', [v(vmm)], [f'm{slot}'], mem='ld'),
        op_aes(S(j), S(j + 1)),
        op_eor(G(j + 3), S(j), x),
        op_eor3(S(j + 13), G(j - 3), G(j), vmm),
        op_aes(G(j), G(j - 3)),
    ]


def fold_convert(k):
    """Applies (or removes) the S3 injections X(k..k+9) of slots k+3..k+12."""
    ops = []
    for i in range(10):
        t = 24 + i % 8
        ops.append(op_ldq(t, 'x8', 16 * (k + i)))
        ops.append(op_eor(S(k + 3 + i), S(k + 3 + i), t))
    return ops


def group_ops(core, mode, k, gsz):
    """Ops of the blocks k .. k+gsz-1 of a loop position (inputs at
    [x8 + 16 k], outputs at [x9 + 16 k]), without the exit check."""
    tmps = (TMP0, TMP1)
    if mode in ('fin_a', 'fin_b', 'fin_c'):
        ops = []
        for b in range(gsz):
            ops += blk_absorb(core, k + b, None, kind=mode, key=VL, tmp=tmps[b])
        return ops
    ops = []
    if mode == 'absorbf':
        ops.append(Op(f'ldp q{TMP0["vin"]}, q{TMP1["vin"]}, [x8, #{16 * k}]', 'ldq',
                      [v(TMP0['vin']), v(TMP1['vin'])], ['x8'], mem='ld', occ=4))
        for b in range(gsz):
            ops += blk_absorb_fold(core, k + b, b, (TMP0, TMP1)[b]['vin'])
        return ops
    if is_chain(core, mode):
        tmps = TMPC
    paired = gsz == 2 and core.pair_ldst
    if paired:
        ops.append(Op(f'ldp q{tmps[0]["vin"]}, q{tmps[1]["vin"]}, [x8, #{16 * k}]', 'ldq',
                      [v(tmps[0]['vin']), v(tmps[1]['vin'])], ['x8'], mem='ld', occ=4))
    for b in range(gsz):
        j = k + b
        tmp = tmps[b]
        inp = ('reg', tmp['vin']) if paired else ('mem', 'x8', 16 * j)
        out = None if paired else ('mem', 'x9', 16 * j)
        if mode == 'absorb':
            ops += blk_absorb(core, j, inp, tmp=tmp)
        elif mode == 'enc':
            ops += blk_enc(core, j, inp, out, tmp=tmp)
        elif is_chain(core, mode):
            ops += blk_dec_chain(core, j, inp, out, tmp=tmp)
        else:
            ops += blk_dec(core, j, inp, out, tmp=tmp)
    if paired and mode in ('enc', 'dec'):
        ops.append(Op(f'stp q{tmps[0]["vr"]}, q{tmps[1]["vr"]}, [x9, #{16 * k}]', 'st', [],
                      [v(tmps[0]['vr']), v(tmps[1]['vr']), 'x9'], mem='st', occ=2))
    return ops


def schedule(core, ops, tail_branch=True):
    """Orders ops for the core. For the in-order core a dummy trailing branch
    (the next exit check) is scheduled with them so that the last cycle can
    pair with it."""
    if not core.inorder:
        return ops
    if tail_branch:
        dummy = op_br('// next exit check')
        out = a55_schedule(list(ops) + [dummy])
        return [o for o in out if o is not dummy]
    return a55_schedule(list(ops))


def lines_of(ops):
    out = []
    for o in ops:
        out += o.lines
    return out


# --------------------------------------------------------------------------
# assembly writer
# --------------------------------------------------------------------------

class Asm:
    def __init__(self, core):
        self.core = core
        self.out = []
        self.pfx = core.ident

    def L(self, name):
        return f'HL({self.pfx}_{name})'

    def label(self, name):
        self.out.append(f'{self.L(name)}:')

    def ins(self, *lines):
        for ln in lines:
            self.out.append('    ' + ln)

    def ops(self, ops):
        self.ins(*lines_of(ops))

    def comment(self, text):
        self.out.append(f'    // {text}')


FRAME = 80    # d8-d15 (64) + x30 (8) + pad
FRAME_F = 144  # + x19-x22 (32) + two 16-byte slots for the folded injections


def frame(core):
    return FRAME_F if core.fold_absorb else FRAME


def prologue(a):
    a.ins(f'sub sp, sp, #{frame(a.core)}',
          'stp d8, d9, [sp]', 'stp d10, d11, [sp, #16]',
          'stp d12, d13, [sp, #32]', 'stp d14, d15, [sp, #48]',
          'str x30, [sp, #64]')
    if a.core.fold_absorb:
        a.ins('stp x19, x20, [sp, #80]', 'stp x21, x22, [sp, #96]')


def epilogue(a):
    a.ins('ldp d8, d9, [sp]', 'ldp d10, d11, [sp, #16]',
          'ldp d12, d13, [sp, #32]', 'ldp d14, d15, [sp, #48]', 'ldr x30, [sp, #64]')
    if a.core.fold_absorb:
        a.ins('ldp x19, x20, [sp, #80]', 'ldp x21, x22, [sp, #96]')
    a.ins(f'add sp, sp, #{frame(a.core)}', 'ret')


def emit_load_state(a, base='x0'):
    """Canonical state -> uniform representation at rotation 0."""
    a.ins(f'ldp q0, q1, [{base}]', f'ldp q2, q3, [{base}, #32]',
          f'ldp q4, q5, [{base}, #64]', f'ldp q6, q7, [{base}, #96]',
          f'ldp q8, q9, [{base}, #128]', f'ldp q10, q11, [{base}, #160]',
          f'ldr q12, [{base}, #192]', f'ldr q{G(-3)}, [{base}, #208]',
          f'ldp q{G(-2)}, q{G(-1)}, [{base}, #224]',
          f'movi v{G(0)}.2d, #0', f'movi v{G(1)}.2d, #0', f'movi v{G(2)}.2d, #0')


def emit_store_state(a, r, base='x0'):
    """Uniform representation at rotation r -> canonical state."""
    t = VSTT
    ops = [op_eor(t[i], G(r - 3 + i), G(r + i)) for i in range(3)]
    a.ops(ops)
    regs = [S(r + i) for i in range(13)] + list(t)
    for i in range(0, 16, 2):
        a.ins(f'stp q{regs[i]}, q{regs[i + 1]}, [{base}, #{16 * i}]')


def emit_partial_helpers(a):
    """ldpart: x12 = ptr, x11 = p (1..15) -> VP zero-padded (exact-length reads).
    stpart: x12 = ptr, x11 = p, VOUT -> p bytes. Clobber x12-x15."""
    a.label('ldpart')
    a.ins('mov x14, xzr', 'and x13, x11, #8', 'add x12, x12, x13',
          f'tbz x11, #2, {a.L("ldp1")}', 'ldr w14, [x12]')
    a.label('ldp1')
    a.ins(f'tbz x11, #1, {a.L("ldp2")}', 'and x13, x11, #4', 'ldrh w15, [x12, x13]',
          'lsl x13, x13, #3', 'lsl x15, x15, x13', 'orr x14, x14, x15')
    a.label('ldp2')
    a.ins(f'tbz x11, #0, {a.L("ldp3")}', 'and x13, x11, #6', 'ldrb w15, [x12, x13]',
          'lsl x13, x13, #3', 'lsl x15, x15, x13', 'orr x14, x14, x15')
    a.label('ldp3')
    a.ins(f'tbnz x11, #3, {a.L("ldp4")}', f'fmov d{VP}, x14', 'ret')
    a.label('ldp4')
    a.ins('ldur x13, [x12, #-8]', f'fmov d{VP}, x13', f'mov v{VP}.d[1], x14', 'ret')
    a.label('stpart')
    a.ins(f'fmov x13, d{VOUT}', f'mov x14, v{VOUT}.d[1]',
          f'tbz x11, #3, {a.L("stp1")}', 'str x13, [x12], #8', 'mov x13, x14')
    a.label('stp1')
    a.ins(f'tbz x11, #2, {a.L("stp2")}', 'str w13, [x12], #4', 'lsr x13, x13, #32')
    a.label('stp2')
    a.ins(f'tbz x11, #1, {a.L("stp3")}', 'strh w13, [x12], #2', 'lsr x13, x13, #16')
    a.label('stp3')
    a.ins(f'tbz x11, #0, {a.L("stp4")}', 'strb w13, [x12]')
    a.label('stp4')
    a.ins('ret')


def emit_mask(a):
    """VMASK = mask with x11 leading 0xff bytes."""
    a.ins(f'adr x13, {a.L("masktab")}', 'add x13, x13, #16', 'sub x13, x13, x11',
          f'ldr q{VMASK}, [x13]')


# --------------------------------------------------------------------------
# rotating loops
# --------------------------------------------------------------------------

def emit_part(a, name, mode, k, cont_label):
    """part{k}: x10 consumed; x11 = partial length; state at rotation k."""
    core = a.core
    a.label(f'{name}_part{k}')
    a.ins(f'cbz x11, {cont_label(k)}', f'add x12, x8, #{16 * k}', f'bl {a.L("ldpart")}')
    if mode == 'absorb':
        ops = blk_absorb(core, k, ('reg', VP))
    elif mode == 'enc':
        ops = blk_enc(core, k, ('reg', VP), None, vout=VOUT)
    else:
        emit_mask(a)
        ops = blk_dec_partial(core, k)
    a.ops(schedule(core, ops))
    if mode in ('enc', 'dec'):
        a.ins(f'add x12, x9, #{16 * k}', f'bl {a.L("stpart")}')
    a.ins(f'b {cont_label((k + 1) % 16)}')


def single_ops(core, mode, k):
    if mode in ('fin_a', 'fin_b', 'fin_c'):
        return blk_absorb(core, k, None, kind=mode, key=VL)
    if mode == 'absorb':
        return blk_absorb(core, k, ('mem', 'x8', 16 * k))
    if mode == 'enc':
        return blk_enc(core, k, ('mem', 'x8', 16 * k), ('mem', 'x9', 16 * k))
    return blk_dec(core, k, ('mem', 'x8', 16 * k), ('mem', 'x9', 16 * k))


def loop_group(core, mode):
    return core.group


def emit_loop(a, name, mode, cont_label=None, exit_code=None, fold_exit=False):
    """Rotating 16-block loop over x10 full blocks (input base x8, output
    base x9, both virtual: the block at rotation k is at base + 16 k). Groups
    of g blocks (g = 1 or 2) share one exit check. Enter through
    entry_stub(). absorb/enc/dec continue at cont_label(r) with the state at
    rotation r after the last full block and the partial block (x11 bytes);
    fin_* loops call exit_code(a, k)."""
    core = a.core
    gsz = loop_group(core, mode)
    for k in range(0, 16, gsz):
        a.label(f'{name}_pos{k}')
        a.ins(f'b.lo {a.L(f"{name}_exit{k}")}')
        ops = group_ops(core, mode, k, gsz)
        ops.append(op_int(f'subs x10, x10, #{gsz}', ['x10', 'nzcv'], ['x10']))
        a.ops(schedule(core, ops))
        if k + gsz == 16:
            if mode in ('absorb', 'absorbf', 'enc', 'dec'):
                a.ins('add x8, x8, #256')
            if mode in ('enc', 'dec'):
                a.ins('add x9, x9, #256')
            a.ins(f'b {a.L(f"{name}_pos0")}')
    for k in range(0, 16, gsz):
        a.label(f'{name}_exit{k}')
        if is_chain(core, mode):
            a.ops(schedule(core, chain_to_uniform(k), tail_branch=False))
        if exit_code is not None:
            if gsz == 2 and not fold_exit:
                a.ins(f'tbz x10, #0, {a.L(f"{name}_exit{k}b")}')
                a.ops(schedule(core, single_ops(core, mode, k)))
                exit_code(a, (k + 1) % 16)
                a.label(f'{name}_exit{k}b')
            exit_code(a, k)
            continue
        if gsz == 2:
            # x10 = remaining - 2: one more full block if bit 0 is set
            a.ins(f'tbz x10, #0, {a.L(f"{name}_part{k}")}')
            a.ops(schedule(core, single_ops(core, mode, k)))
            a.ins(f'b {a.L(f"{name}_part{k + 1}")}')
    if exit_code is None:
        for k in range(16):
            emit_part(a, name, mode, k, cont_label)


def entry_stub(a, name, mode, r, inp=None, out=None):
    """Sets the virtual bases for rotation r and enters loop `name` with
    x10 = number of full blocks (absorb/enc/dec) or the fin block count."""
    core = a.core
    gsz = loop_group(core, mode)
    if inp is not None:
        a.ins(f'sub x8, {inp}, #{16 * r}' if r else f'mov x8, {inp}')
    if out is not None:
        a.ins(f'sub x9, {out}, #{16 * r}' if r else f'mov x9, {out}')
    if gsz == 2 and r % 2 == 1:
        a.ins(f'cbz x10, {a.L(f"{name}_part{r}")}')
        a.ops(schedule(core, single_ops(core, mode, r)))
        a.ins('sub x10, x10, #1')
        if r == 15:
            a.ins('add x8, x8, #256')
            if out is not None:
                a.ins('add x9, x9, #256')
        r = (r + 1) % 16
    if is_chain(core, mode):
        a.ops(schedule(core, chain_from_uniform(r), tail_branch=False))
    a.ins(f'subs x10, x10, #{gsz}', f'b {a.L(f"{name}_pos{r}")}')


def absorb_entry(a, name, inp):
    """Enters the absorb loop `name` (and its folded variant name+'f' when the
    core has one) at rotation 0 with x10 = number of full blocks."""
    core = a.core
    if not core.fold_absorb:
        entry_stub(a, name, 'absorb', 0, inp=inp)
        return
    a.ins(f'mov x8, {inp}', f'cmp x10, #{FOLD_MIN}', f'b.lo {a.L(f"{name}_std")}')
    a.ops(fold_convert(0))
    a.ins('sub x10, x10, #10', 'subs x10, x10, #2', f'b {a.L(f"{name}f_pos0")}')
    a.label(f'{name}_std')
    a.ins('subs x10, x10, #2', f'b {a.L(f"{name}_pos0")}')


def emit_absorb_loops(a, name, cont_label):
    core = a.core
    if core.fold_absorb:
        def back(aa, k):
            # x10 = remaining - 12 (remaining = 10 or 11)
            aa.ops(fold_convert(k))
            aa.ins('add x10, x10, #12', 'subs x10, x10, #2', f'b {aa.L(f"{name}_pos{k}")}')
        emit_loop(a, name + 'f', 'absorbf', exit_code=back, fold_exit=True)
    emit_loop(a, name, 'absorb', cont_label=cont_label)


# --------------------------------------------------------------------------
# initialization (straight line, ends at rotation 0)
# --------------------------------------------------------------------------

def emit_init(a, key, nonce):
    core = a.core
    # Slots 0..15 as first used: the S3 injections of the initial words are
    # folded in, and slots 13..15 receive two equal (cancelling) injections.
    a.ins(f'ldp q{VK0}, q{VK1}, [{key}]', f'ldr q10, [{nonce}]',
          f'ldr q0, {a.L("c0")}', f'ldr q7, {a.L("c1")}', f'ldr q15, {a.L("c01")}',
          f'ldr q{G(1)}, {a.L("a0")}', f'ldr q{G(2)}, {a.L("ac01")}',
          f'movi v{G(0)}.2d, #0',
          f'aese v{G(0)}.16b, v{VK1}.16b', f'aesmc v{G(0)}.16b, v{G(0)}.16b',  # A(K1)
          f'mov v1.16b, v{VK0}.16b',             # K0
          f'mov v2.16b, v0.16b',                 # C0
          f'eor v3.16b, v10.16b, v{VK0}.16b',    # N ^ K0
          f'mov v4.16b, v{VK1}.16b',             # 0 ^ K1
          'movi v5.2d, #0',                      # K0 ^ K0
          f'mov v6.16b, v{VK1}.16b',             # 0 ^ K1
          f'eor v12.16b, v7.16b, v{VK1}.16b',    # C1 ^ K1
          f'eor v7.16b, v7.16b, v{VK0}.16b',     # C1 ^ K0
          'movi v8.2d, #0',                      # K1 ^ K1
          f'mov v9.16b, v{VK0}.16b',             # 0 ^ K0
          f'eor v11.16b, v0.16b, v{VK0}.16b',    # C0 ^ K0  (v10 = N ^ K1 ^ K1 = N)
          f'mov v13.16b, v{VK1}.16b',            # K1
          'movi v14.2d, #0')                     # 0
    ops = []
    for j in range(32):
        x = VK0 if j % 2 == 0 else VK1
        ops += blk_absorb(core, j, None, kind='init', key=x)
    a.ops(schedule(core, ops, tail_branch=False))


# --------------------------------------------------------------------------
# finalization (rotating loops, shared by finalize/seal/open/mac)
# --------------------------------------------------------------------------

def fin_enter(a, name, mode, r, count):
    """Enters fin loop `name` at rotation r for `count` blocks."""
    core = a.core
    gsz = loop_group(core, mode)
    if gsz == 2 and r % 2 == 1:
        a.ops(schedule(core, single_ops(core, mode, r)))
        count -= 1
        r = (r + 1) % 16
    a.ins(f'mov x10, #{count - gsz}', f'cmp x10, #0', f'b {a.L(f"{name}_pos{r}")}')


def emit_fin(a):
    """fin_entry{r}: state at rotation r, x16 = AD length, x17 = message
    length (bytes), x7 = tag pointer. Writes the tag and returns.
    Phases: fa (10 blocks, S3 injections of the entry words), fb (10),
    fc (12, tag accumulation); the length block is absorbed 32 times."""
    for r in range(16):
        a.label(f'fin_entry{r}')
        a.ins(f'bl {a.L("fin_setup")}')
        fin_enter(a, 'fa', 'fin_a', r, 10)
    a.label('fin_setup')
    a.ins('lsl x13, x16, #3', 'lsl x14, x17, #3', f'fmov d{VL}, x13', f'mov v{VL}.d[1], x14',
          f'movi v{VACC}.2d, #0', 'ret')

    def fa_exit(aa, k):
        fin_enter(aa, 'fb', 'fin_b', k, 10)

    def fb_exit(aa, k):
        fin_enter(aa, 'fc', 'fin_c', k, 12)

    def fc_exit(aa, k):
        # tag = acc ^ S0'(16) (slot register s[k]) ^ (G ^ T) of the last three blocks
        u = TMP0['vu']
        ops = eor3_ops(aa.core, VACC, VACC, S(k), G(k - 3), pre=u) + \
            eor3_ops(aa.core, VACC, VACC, G(k), G(k - 2), pre=u) + \
            eor3_ops(aa.core, VACC, VACC, G(k + 1), G(k - 1), pre=u) + \
            [op_eor(VACC, VACC, G(k + 2))]
        aa.ops(schedule(aa.core, ops, tail_branch=False))
        aa.ins(f'str q{VACC}, [x7]', f'b {aa.L("done")}')

    emit_loop(a, 'fa', 'fin_a', exit_code=fa_exit)
    emit_loop(a, 'fb', 'fin_b', exit_code=fb_exit)
    emit_loop(a, 'fc', 'fin_c', exit_code=fc_exit)


# --------------------------------------------------------------------------
# kernel set file
# --------------------------------------------------------------------------

def gen_file(core):
    a = Asm(core)
    I = core.ident
    hdr = [
        f'/*',
        f' * HiAE kernel set "{core.name}" ({core.doc}).',
        f' * Generated by tools/asmgen/gen_arm.py -- do not edit.',
        f' * State layout, block recurrence and loop structure: tools/asmgen/arm_hiae.py.',
        f' */',
        '#include "../hiae_asm.h"',
        '#if HIAE_ASM_AARCH64',
        '#if defined(__APPLE__)',
        '#define HL(x) L_hiae_##x',
        '#else',
        '#define HL(x) .L_hiae_##x',
        '#endif',
        '    .arch_extension aes',
    ]
    if core.eor3:
        hdr.append('    .arch_extension sha3')

    def func(name):
        a.out.append('')
        a.out.append(f'hiae_func hiae_k_{I}_{name}')

    def endf(name):
        a.out.append(f'hiae_endfunc hiae_k_{I}_{name}')

    store = lambda r: a.L(f'store{r}')
    fin = lambda r: a.L(f'fin_entry{r}')

    # init(state, key, nonce)
    func('init')
    prologue(a)
    emit_init(a, 'x1', 'x2')
    a.ins(f'b {store(0)}')
    endf('init')

    # absorb(state, src, len)
    func('absorb')
    prologue(a)
    emit_load_state(a)
    a.ins('lsr x10, x2, #4', 'and x11, x2, #15')
    absorb_entry(a, 'ab', 'x1')
    emit_absorb_loops(a, 'ab', store)
    endf('absorb')

    # enc(state, dst, src, len)
    func('enc')
    prologue(a)
    emit_load_state(a)
    a.ins('lsr x10, x3, #4', 'and x11, x3, #15')
    entry_stub(a, 'en', 'enc', 0, inp='x2', out='x1')
    emit_loop(a, 'en', 'enc', cont_label=store)
    endf('enc')

    # dec(state, dst, src, len)
    func('dec')
    prologue(a)
    emit_load_state(a)
    a.ins('lsr x10, x3, #4', 'and x11, x3, #15')
    entry_stub(a, 'de', 'dec', 0, inp='x2', out='x1')
    emit_loop(a, 'de', 'dec', cont_label=store)
    endf('dec')

    # finalize(state, ad_len, msg_len, tag)
    func('finalize')
    prologue(a)
    emit_load_state(a)
    a.ins('mov x16, x1', 'mov x17, x2', 'mov x7, x3', f'b {fin(0)}')
    endf('finalize')

    # seal / open (key, nonce, ad, ad_len, src, dst, len, tag)
    for fn, mode, pfx in (('seal', 'enc', 'se'), ('open', 'dec', 'op')):
        func(fn)
        prologue(a)
        a.ins('mov x16, x3', 'mov x17, x6')
        emit_init(a, 'x0', 'x1')
        msg = lambda r, pfx=pfx: a.L(f'{pfx}_msg{r}')
        a.ins(f'cbz x3, {msg(0)}', 'lsr x10, x3, #4', 'and x11, x3, #15')
        absorb_entry(a, f'{pfx}a', 'x2')
        emit_absorb_loops(a, f'{pfx}a', msg)
        for r in range(16):
            a.label(f'{pfx}_msg{r}')
            a.ins(f'cbz x6, {fin(r)}', 'lsr x10, x6, #4', 'and x11, x6, #15')
            entry_stub(a, f'{pfx}m', mode, r, inp='x4', out='x5')
        emit_loop(a, f'{pfx}m', mode, cont_label=fin)
        endf(fn)

    # mac(key, nonce, data, len, tag)
    func('mac')
    prologue(a)
    a.ins('mov x16, x3', 'mov x17, xzr', 'mov x7, x4')
    emit_init(a, 'x0', 'x1')
    a.ins(f'cbz x3, {fin(0)}', 'lsr x10, x3, #4', 'and x11, x3, #15')
    absorb_entry(a, 'ma', 'x2')
    emit_absorb_loops(a, 'ma', fin)
    endf('mac')

    # shared code (reached only by branches from the functions above)
    a.out.append('')
    a.out.append('    .p2align 6')
    for r in range(16):
        a.label(f'store{r}')
        emit_store_state(a, r)
        a.ins(f'b {a.L("done")}')
    emit_fin(a)
    a.label('done')
    epilogue(a)
    emit_partial_helpers(a)
    a.out.append('    .p2align 4')
    for nm, val in (('c0', C0), ('c1', C1), ('c01', C01), ('a0', A_ZERO), ('ac01', A_C01),
                    ('masktab', bytes([255] * 16 + [0] * 16))):
        a.label(nm)
        for i in range(0, len(val), 16):
            a.ins('.byte ' + ', '.join(f'0x{b:02x}' for b in val[i:i + 16]))
    tail = ['#endif', 'HIAE_ASM_FILE_END', '']
    return '\n'.join(hdr + a.out + tail)
