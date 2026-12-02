"""Packed 3-lane (zmm) bulk absorption and encryption.

Stream form. Number the blocks of a phase j = 0, 1, ... and write Z[j] for the
new S0 of block j and M[j] for its message (Z[k-16] = S[k] of the state at
block 0, M[j] = 0 for j < 0). Let W[k] = Z[k] ^ M[k+3] (Z[k] after its S13
injection). Before block j,
    S0 ^ S1 = W[j-16] ^ W[j-15] ^ M[j-3] ^ M[j-2],  S13 = Z[j-3],  S9 = W[j-7]
so with U[j] = S0 ^ S1:
    T[j] = AESENC(U[j], M[j]),  Z[j] = AESENC(Z[j-3], T[j]),  C[j] = T[j] ^ ROTL40(W[j-7]).
The only recurrence is Z[j-3] -> Z[j]: blocks 3g, 3g+1, 3g+2 are independent
and share one 512-bit AESENC (lanes 0..2, lane 3 unused). For group g:
    Mv[g]  = M[3g..3g+3]          (64-byte load)
    Y[g]   = Z[3g..3g+2]          Y[g] = AESENC(Y[g-1], T[g]),  T[g] = AESENC(U[g], Mv[g])
    Wv[g]  = W[3g..3g+2]          = Y[g] ^ Mv[g+1]
    Wsh[g] = W[3g-1..3g+2]        = (Wv[g-1].2, Wv[g].0, Wv[g].1, Wv[g].2)   (vpermi2q)
    U[g+1] = Wsh[g-4] ^ Wv[g-4] ^ Mv[g] ^ M[3g+1..3g+4]
    C[g]   = T[g] ^ ROTL40(Wsh[g-2])
Eight vector operations per three blocks (encryption), six for absorption.
All message words come from loads issued before the group's ciphertext store
covers them, so dst == src works. The loop runs six groups (288 bytes) per
iteration so that every history register has a fixed name; 0..5 remaining
groups run in an epilogue variant. Entry builds the history from the
canonical xmm state; exit writes the canonical state with zmm stores, from
which the 128-bit code (remaining 2..4 blocks and the partial block) reloads it.
"""
from vaes_ir import V, Mem
from vaes_cform import ROT

WSH = [V(16 + i) for i in range(6)]
WV = [V(22 + i) for i in range(6)]
U = [V(28), V(29)]
Y = [V(30), V(14)]
MV = [V(0), V(1)]
T = [V(2), V(3)]
TAP = [V(4), V(5)]
SCR = [V(6), V(7)]
MVP = [V(8), V(9)]
IDX = V(12)
KST = 2   # qword mask 0x3f: lanes 0..2
KL2 = 3   # qword mask 0x30: lane 2


def rodata(sid):
    return [f'hiae_data_label .Lgidx_{sid}', '    .quad 4, 5, 8, 9, 10, 11, 12, 13']


def gidx(c):
    return Mem(None, 0, 64, 'const', sym=f'.Lgidx_{c.sid}')


def group(c, kind, g, src, dst):
    """Group with body index g (0..5) at displacement 48 g."""
    a = c.a
    mv = MV[g % 2]
    y_prev, y_new = Y[(g - 1) % 2], Y[g % 2]
    u, u_next = U[g % 2], U[(g + 1) % 2]
    t = T[g % 2]
    wv_new, wv_old = WV[(g - 1) % 6], WV[(g - 2) % 6]
    wsh_new = WSH[(g - 1) % 6]
    a.load(Mem(src, 48 * g, 64, 'src'), mv, w=512)
    a.aesenc(mv, u, t, w=512)                         # T[g]
    a.aesenc(t, y_prev, y_new, w=512)                 # Y[g]
    a.xor(mv, y_prev, wv_new, w=512)                  # Wv[g-1]
    if c.cfg.get('pk_idx', 'load') == 'load':
        a.load(gidx(c), wsh_new, w=512)
        a.permi2q(wsh_new, wv_old, wv_new)            # Wsh[g-1]
    else:   # index kept in IDX; permute a copy of Wv[g-2]
        a.mov(wv_old, wsh_new, w=512)
        a._op('vpermt2q', 'perm', 512, [wv_new, IDX], wsh_new, dst_is_src=True)
    if c.cfg.get('pk_mvp', 'load') == 'load':
        mp = Mem(src, 48 * g + 16, 64, 'src')         # M[3g+1..3g+4]
    else:   # M[3g+1..3g+3] = Mv[g] shifted down one lane
        mp = MVP[g % 2]
        a.valignq(2, mv, mv, mp)
    if c.cfg.get('pk_reassoc', 1):
        # Wv[g-4] is dead after this group except through U: fold the message
        # terms into it so that the gathered Wsh[g-4] (the late operand) is a
        # single XOR away from the AES round.
        a.tern(0x96, mp, mv, WV[(g - 4) % 6], w=512)
        a.xor(WSH[(g - 4) % 6], WV[(g - 4) % 6], u_next, w=512)    # U[g+1]
    else:
        a.xor(WV[(g - 4) % 6], WSH[(g - 4) % 6], u_next, w=512)
        a.tern(0x96, mp, mv, u_next, w=512)
    if kind == 'enc':
        tp = TAP[g % 2]
        a.shufb(ROT, WSH[(g - 2) % 6], tp, w=512)
        a.xor(tp, t, t, w=512)
        a.store(t, Mem(dst, 48 * g, 48, 'dst'), w=512, mask=KST, byte_mask=False)


def entry(c, src):
    """History for body group 0 from the canonical state in xmm0..15."""
    a = c.a

    def build(dst, ks):
        a.vinserti(1, V(ks[1]), V(ks[0]), dst)
        for i, k in enumerate(ks[2:], 2):
            a.vinserti(i, V(k), dst, dst)
    p = 0
    u = U[p % 2]
    s1, s2 = WSH[(p + 1) % 6], WV[(p + 1) % 6]
    a.xor(V(1), V(0), u)
    a.xor(V(2), V(1), s1)
    a.xor(V(3), V(2), s2)
    a.xor(Mem(src, 0, 16, 'src'), s2, s2)
    a.vinserti(1, s1, u, u)
    a.vinserti(2, s2, u, u)
    build(Y[(p - 1) % 2], [13, 14, 15])
    build(WSH[(p - 2) % 6], [9, 10, 11, 12])
    build(WV[(p - 2) % 6], [10, 11, 12])
    build(WSH[(p - 3) % 6], [6, 7, 8, 9])
    build(WV[(p - 3) % 6], [7, 8, 9])
    build(WSH[(p - 4) % 6], [3, 4, 5, 6])
    build(WV[(p - 4) % 6], [4, 5, 6])


def entry_mem(c, base, region, src):
    """History for body group 0 from the canonical state at [base, base+256):
    every vector is a window of consecutive words (64-byte loads)."""
    a = c.a
    p = 0
    m = lambda off, size=64: Mem(base, off, size, region)
    a.load(m(48), WSH[(p - 4) % 6], w=512)    # S3..S6
    a.load(m(64), WV[(p - 4) % 6], w=512)     # S4..S7
    a.load(m(96), WSH[(p - 3) % 6], w=512)    # S6..S9
    a.load(m(112), WV[(p - 3) % 6], w=512)    # S7..S10
    a.load(m(144), WSH[(p - 2) % 6], w=512)   # S9..S12
    a.load(m(160), WV[(p - 2) % 6], w=512)    # S10..S13
    a._op('vmovdqu64', 'load', 512, [m(208, 48)], Y[(p - 1) % 2], mask=KST, zero=True)
    u, t = U[p % 2], WSH[(p + 1) % 6]
    a.load(m(0), u, w=512)
    a.xor(m(16), u, u, w=512)                 # S0^S1, S1^S2, S2^S3, S3^S4
    a.bcast(Mem(src, 0, 16, 'src'), t)
    a.xor(t, u, u, w=512, mask=KL2)           # lane 2 ^= M[0]


def exit_(c, last, base, region):
    """Canonical state after the group with body index `last` -> memory."""
    a = c.a
    L = last
    x, yl = SCR
    a.mov(WSH[(L - 4) % 6], x, w=512)
    a.xor(MV[L % 2], x, x, w=512, mask=KST)
    a.store(x, Mem(base, 0, 64, region), w=512)
    a.store(WV[(L - 3) % 6], Mem(base, 64, 64, region), w=512)
    a.store(WV[(L - 2) % 6], Mem(base, 112, 64, region), w=512)
    a.store(WV[(L - 1) % 6], Mem(base, 160, 64, region), w=512)
    a.load(gidx(c), yl, w=512)
    a.permi2q(yl, WV[(L - 1) % 6], Y[L % 2])
    a.store(yl, Mem(base, 192, 64, region), w=512)


def lookahead(c):
    """Blocks read beyond the last packed group (M[3g+1..3g+4] load: 2)."""
    return 2 if c.cfg.get('pk_mvp', 'load') == 'load' else 1


def emit(c, kind, src, dst, ln, base, region, gtmp, from_mem):
    """Packed bulk over the first groups of [src, src+ln). Precondition:
    ln >= 16 * (12 + lookahead) (at least four groups); the canonical state
    is at [base, base+256) (from_mem) or in xmm0..15. Advances src/dst/ln
    and leaves the canonical state at [base, base+256)."""
    a = c.a
    from vaes_ir import MODELS
    a.flush()
    saved = a.model
    a.model = MODELS[c.cfg.get('pmodel', c.cfg['model'])]
    g32 = gtmp[0]
    la = 16 * lookahead(c)
    if kind == 'enc':      # the 128-bit code loaded only the low lane
        a.load(Mem(None, 0, 64, 'const', sym=f'.Lrot_{c.sid}'), ROT, w=512)
    a.g(f'movl $0x3f, %{g32}')
    a.g(f'kmovw %{g32}, %k{KST}')
    if from_mem:
        a.g(f'movl $0x30, %{g32}')
        a.g(f'kmovw %{g32}, %k{KL2}')
        entry_mem(c, base, region, src)
    else:
        entry(c, src)      # reads xmm12 (S12) before IDX is loaded
    if c.cfg.get('pk_idx', 'load') != 'load':
        a.load(gidx(c), IDX, w=512)
    a.flush()
    ltop, ltest = a.newlabel('ploop'), a.newlabel('ptest')
    a.g(f'jmp {ltest}')
    a.raw('    .p2align 5')
    a.label(ltop)
    for g in range(6):
        group(c, kind, g, src, dst)
    a.flush()
    a.g(f'addq $288, %{src}')
    if kind == 'enc':
        a.g(f'addq $288, %{dst}')
    a.g(f'subq $288, %{ln}')
    a.label(ltest)
    a.g(f'cmpq ${288 + la}, %{ln}')
    a.g(f'jae {ltop}')
    # epilogue: r = floor((ln - la) / 48) groups, ln in [la, 288 + la)
    ldone = a.newlabel('pdone')
    labels = {r: a.newlabel(f'pep{r}') for r in range(6)}
    for r in (5, 4, 3, 2, 1):
        a.g(f'cmpq ${la + 48 * r}, %{ln}')
        a.g(f'jae {labels[r]}')
    a.g(f'jmp {labels[0]}')
    for r in range(6):
        a.label(labels[r])
        for g in range(r):
            group(c, kind, g, src, dst)
        exit_(c, (r - 1) % 6, base, region)
        a.flush()
        if r:
            a.g(f'addq ${48 * r}, %{src}')
            if kind == 'enc':
                a.g(f'addq ${48 * r}, %{dst}')
            a.g(f'subq ${48 * r}, %{ln}')
        a.g(f'jmp {ldone}')
    a.label(ldone)
    a.model = saved


def pmin(c, kind, fused=False):
    """Smallest length (bytes) that takes the packed path (at least four
    groups plus the lookahead). Fused one-shot functions have their own
    thresholds: there the entry waits for the preceding phase."""
    key = ('pmin_f' if fused else 'pmin_') + ('enc' if kind == 'enc' else 'abs')
    return max(c.cfg.get(key, 512), 16 * (12 + lookahead(c)))


def api_bulk(c, kind, src, dst, ln, gtmp):
    """API absorb/enc: state at (%rdi)."""
    from vaes_cform import load_state
    a = c.a
    lskip = a.newlabel('pskip')
    a.g(f'cmpq ${pmin(c, kind)}, %{ln}')
    a.g(f'jb {lskip}')
    mem = c.cfg.get('pk_entry', 'ins') == 'mem'
    if not mem:
        load_state(a, 'rdi')
    emit(c, kind, src, dst, ln, 'rdi', 'state', gtmp, mem)
    a.label(lskip)


def fused_bulk(c, kind, src, dst, ln, gtmp):
    """Fused: state in xmm0..15; uses the 64-byte aligned frame at (%rsp)."""
    from vaes_cform import load_state
    a = c.a
    lskip = a.newlabel('pskip')
    a.g(f'cmpq ${pmin(c, kind, True)}, %{ln}')
    a.g(f'jb {lskip}')
    mem = c.cfg.get('pk_entry', 'ins') == 'mem'
    if mem:
        from vaes_cform import store_state
        store_state(a, 'rsp', 0, 'stack')
    emit(c, kind, src, dst, ln, 'rsp', 'stack', gtmp, mem)
    load_state(a, 'rsp', 'stack')
    a.label(lskip)
