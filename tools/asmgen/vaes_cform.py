"""Canonical-form ("C-form") HiAE operators on 128-bit registers.

The sixteen state words live in xmm0..xmm15; before block j of a phase the
logical word S[k] is in register (k + rot) % 16 with rot = j mod 16, so the
state never moves (the update writes the new S[0] into the register that
becomes S[15]). Message words, temporaries and constants use xmm16..xmm31.

Block j with message M (A = one AES round, AESENC(x, k) = A(x) ^ k):
    T = AESENC(S0 ^ S1, M); S0' = AESENC(S13, T); S3 ^= M; S13 ^= M
    C = T ^ ROTL40(S9)                                   (encryption)
Decryption keeps the S3 injection deferred ("lazy" form): the registers V
hold S except S0 = V0 ^ M[j-3], S1 = V1 ^ M[j-2], S2 = V2 ^ M[j-1]. With
D[j] = V0 ^ V1 (computed two blocks ahead as V2 ^ V3),
    K = C ^ ROTL40(V9);  M = AESENC(D ^ M[j-3] ^ M[j-2], K)
    V0' = AESENC(V13, K); V13 ^= M
and the chain M[j-2] -> xor -> AES -> M[j] is the only recurrence.
The deferred injections are applied when the phase ends.
"""
from vaes_ir import V, Mem

ROT = V(31)          # ROTL40 byte-shuffle control (xmm31 / zmm31)
NSTATE = 16


def S(rot, k):
    return V((k + rot) % NSTATE)


class Regs:
    """Temporary register rotation for one phase kind."""

    def __init__(self, kind):
        self.kind = kind
        if kind == 'dec':
            self.M = [V(16 + i) for i in range(4)]   # M[j % 4]
            self.D = [V(20 + i) for i in range(4)]   # D[j % 4] / U[j]
            self.K = [V(24 + i) for i in range(4)]   # K[j % 4]
            self.U = [V(28), V(29), V(28), V(29)]    # tern_dst only
        else:
            self.M = [V(16 + i) for i in range(4)]
            self.T = [V(20 + i) for i in range(4)]
            self.C = [V(24 + i) for i in range(4)]
        self.tmp = [V(28), V(29), V(30)]


# ---------------------------------------------------------------- block operators


def absorb_block(a, rot, m, t, msrc=None):
    """Absorb one block. m: register holding M (loaded from msrc if given)."""
    if msrc is not None:
        a.load(msrc, m)
    a.xor(S(rot, 1), S(rot, 0), t)
    a.aesenc(m, t, t)
    a.aesenc(t, S(rot, 13), S(rot, 0))
    a.xor(m, S(rot, 3), S(rot, 3))
    a.xor(m, S(rot, 13), S(rot, 13))


def enc_block(a, rot, m, t, c, msrc=None, cdst=None, cmask=None):
    if msrc is not None:
        a.load(msrc, m)
    a.xor(S(rot, 1), S(rot, 0), t)
    a.aesenc(m, t, t)
    a.shufb(ROT, S(rot, 9), c)
    a.aesenc(t, S(rot, 13), S(rot, 0))
    a.xor(m, S(rot, 3), S(rot, 3))
    a.xor(m, S(rot, 13), S(rot, 13))
    a.xor(t, c, c)
    if cdst is not None:
        a.store(c, cdst, mask=cmask)


def dec_u(a, R, j, chain, fold):
    """U[j] = V0 ^ V1 ^ M[j-3] ^ M[j-2] from D[j] (for 'look' D[j] already
    holds M[j-3]). fold: the phase started at block 0 without a loop, so
    M[i] for i < 0 is known to be zero and its terms are dropped."""
    m2, m3 = R.M[(j - 2) % 4], R.M[(j - 3) % 4]
    d = R.D[j % 4]
    live2 = not fold or j - 2 >= 0
    live3 = not fold or j - 3 >= 0
    if fold:
        # short folded tail: D[j] = V0 ^ V1 here (V0, V1 are old values, so
        # this is off the chain) instead of two blocks ahead
        rot = j % NSTATE
        a.xor(S(rot, 1), S(rot, 0), d)
        if chain == 'look' and live3:
            a.xor(m3, d, d)
    if chain == 'look':
        if live2:
            a.xor(m2, d, d)
        return d
    if live2 and live3:
        if chain == 'tern':
            a.tern(0x96, m3, m2, d)
            return d
        if chain == 'tern_dst':   # newest injection in the ternlog destination
            u = R.U[j % 4]
            a.mov(m2, u)
            a.tern(0x96, m3, d, u)
            return u
        a.xor(m3, d, d)           # xor2: the older injection first, the newest last
        a.xor(m2, d, d)
        return d
    if live2:
        a.xor(m2, d, d)
    return d


def dec_d2(a, R, j, rot, chain, fold):
    """D[j+2] = V2 ^ V3 (look: ^ M[j-1]) before block j updates the state
    (folded tails compute D[j] in block j instead)."""
    if fold:
        return
    d2 = R.D[(j + 2) % 4]
    a.xor(S(rot, 3), S(rot, 2), d2)
    if chain == 'look' and (not fold or j - 1 >= 0):
        a.xor(R.M[(j - 1) % 4], d2, d2)


def dec_block(a, R, j, rot, csrc, mdst, chain='tern', fold=False):
    """Lazy-form decryption of block j (rot = j mod 16 statically)."""
    m, k = R.M[j % 4], R.K[j % 4]
    a.shufb(ROT, S(rot, 9), k)
    a.xor(csrc, k, k)
    u = dec_u(a, R, j, chain, fold)
    a.aesenc(k, u, m)
    a.aesenc(k, S(rot, 13), S(rot, 0))
    a.xor(m, S(rot, 13), S(rot, 13))
    dec_d2(a, R, j, rot, chain, fold)
    a.store(m, mdst)


def dec_entry(a, R, fold=False):
    """Lazy-form setup at block 0: M[-1..-3] = 0, D[0], D[1] (nothing when
    folded: the terms are dropped and D[j] is formed in block j)."""
    if fold:
        return
    for i in (1, 2, 3):
        a.zero(R.M[(-i) % 4])
    a.xor(S(0, 1), S(0, 0), R.D[0])
    a.xor(S(0, 2), S(0, 1), R.D[1])


def dec_exit(a, R, n, fold=False):
    """Apply the deferred S3 injections after block n-1 (n mod 16 = rot)."""
    rot = n % NSTATE
    for k in range(3):
        if not fold or n - 3 + k >= 0:
            a.xor(R.M[(n - 3 + k) % 4], S(rot, k), S(rot, k))


def dec_partial(a, R, j, csrc, mdst, kmask, chain='tern', fold=False):
    """Final partial block j (mask register kmask): keystream, clear unused
    bytes, absorb the recovered plaintext block."""
    rot = j % NSTATE
    m, k = R.M[j % 4], R.K[j % 4]
    t = R.tmp[0]
    a.load(csrc, k, mask=kmask)
    a.shufb(ROT, S(rot, 9), t)
    a.xor(t, k, k)
    u = dec_u(a, R, j, 'xor2' if chain == 'tern_dst' else chain, fold)
    a.aesenc(k, u, m)
    a._op('vmovdqu8', 'alu', 128, [m], m, mask=kmask, zero=True)
    a.store(m, mdst, mask=kmask)
    a.aesenc(m, u, t)                         # T = A(U) ^ M
    a.aesenc(t, S(rot, 13), S(rot, 0))
    a.xor(m, S(rot, 13), S(rot, 13))
    dec_d2(a, R, j, rot, chain, fold)


# ---------------------------------------------------------------- register rotation


def rotate_moves(a, r, tmp):
    """Make the state canonical: V(k) <- V((k + r) % 16) with register moves."""
    r %= NSTATE
    if r == 0:
        return
    done = set()
    for start in range(NSTATE):
        if start in done:
            continue
        cyc = []
        k = start
        while k not in done:
            done.add(k)
            cyc.append(k)
            k = (k + r) % NSTATE
        a.mov(V(cyc[0]), tmp)
        for i in range(len(cyc) - 1):
            a.mov(V(cyc[i + 1]), V(cyc[i]))
        a.mov(tmp, V(cyc[-1]))


def store_state(a, sreg, r, region='state'):
    for k in range(NSTATE):
        a.store(S(r, k), Mem(sreg, 16 * k, 16, region))


def load_state(a, sreg, region='state'):
    for k in range(NSTATE):
        a.load(Mem(sreg, 16 * k, 16, region), V(k))


# ---------------------------------------------------------------- phases


class Phase:
    """Absorb / encrypt / decrypt over a run of bytes, starting from the
    canonical register state (rot 0). Emits a 16-block loop and a binary
    tail tree with static rotation tracking. finish(r, info) emits the end of
    each path (state in rotation r; for dec the deferred injections are
    already applied)."""

    def __init__(self, a, kind, src, dst, ln, kreg='eax', cfg=None):
        self.a, self.kind, self.src, self.dst, self.ln = a, kind, src, dst, ln
        self.R = Regs(kind)
        self.kreg = kreg
        self.cfg = cfg or {}
        self.fold = False

    # --- per block
    def block(self, j, off):
        a, R = self.a, self.R
        fold = self.fold
        rot = j % NSTATE
        if self.kind == 'absorb':
            absorb_block(a, rot, R.M[j % 4], R.T[j % 4], Mem(self.src, off, 16, 'src'))
        elif self.kind == 'enc':
            enc_block(a, rot, R.M[j % 4], R.T[j % 4], R.C[j % 4],
                      Mem(self.src, off, 16, 'src'), Mem(self.dst, off, 16, 'dst'))
        else:
            dec_block(a, R, j, rot, Mem(self.src, off, 16, 'src'), Mem(self.dst, off, 16, 'dst'),
                      chain=self.cfg.get('dec_chain', 'tern'), fold=fold)

    def partial(self, j, off, kmask=1):
        a, R = self.a, self.R
        rot = j % NSTATE
        src = Mem(self.src, off, 16, 'src')
        if self.kind == 'absorb':
            m = R.M[j % 4]
            a.load(src, m, mask=kmask)
            absorb_block(a, rot, m, R.T[j % 4])
        elif self.kind == 'enc':
            m = R.M[j % 4]
            a.load(src, m, mask=kmask)
            enc_block(a, rot, m, R.T[j % 4], R.C[j % 4], cdst=Mem(self.dst, off, 16, 'dst'),
                      cmask=kmask)
        else:
            dec_partial(a, R, j, src, Mem(self.dst, off, 16, 'dst'), kmask,
                        chain=self.cfg.get('dec_chain', 'tern'), fold=self.fold)

    def emit(self, finish, loop=True):
        a = self.a
        fold_dec = self.kind == 'dec' and loop
        lnoloop = a.newlabel('noloop') if fold_dec else None
        if loop:
            lend = a.newlabel('tail')
            ltop = a.newlabel('loop')
            a.g(f'cmpq $256, %{self.ln}')
            a.g(f'jb {lnoloop or lend}')
            if self.kind == 'dec':
                dec_entry(a, self.R)
            a.raw('    .p2align 5')
            a.label(ltop)
            pf = self.cfg.get('pf', 0)
            if pf:
                for line in range(4):
                    a.gs(f'prefetcht0 {pf + 64 * line}(%{self.src})', rd=(self.src,), cls='load')
                    if self.kind != 'absorb' and self.cfg.get('pfdst', 0):
                        a.gs(f'prefetcht0 {pf + 64 * line}(%{self.dst})', rd=(self.dst,), cls='load')
            un = self.cfg.get('unroll', 1) if self.kind in self.cfg.get('unroll_kinds', 'absorb,enc,dec') else 1
            if un > 1:
                # 256 * un bytes per iteration, then at most un-1 single
                # 256-byte iterations (same register naming every 16 blocks)
                lone, lchk = a.newlabel('one'), a.newlabel('chk')
                a.g(f'cmpq ${256 * un}, %{self.ln}')
                a.g(f'jb {lchk}')
                for j in range(16 * un):
                    self.block(j, 16 * j)
                a.flush()
                a.g(f'addq ${256 * un}, %{self.src}')
                if self.kind != 'absorb':
                    a.g(f'addq ${256 * un}, %{self.dst}')
                a.g(f'subq ${256 * un}, %{self.ln}')
                a.g(f'cmpq ${256 * un}, %{self.ln}')
                a.g(f'jae {ltop}')
                a.label(lchk)
                a.g(f'cmpq $256, %{self.ln}')
                a.g(f'jb {lend}')
                a.label(lone)
            for j in range(16):
                self.block(j, 16 * j)
            a.flush()
            a.g(f'addq $256, %{self.src}')
            if self.kind != 'absorb':
                a.g(f'addq $256, %{self.dst}')
            a.g(f'subq $256, %{self.ln}')
            a.g(f'cmpq $256, %{self.ln}')
            a.g(f'jae {lone if un > 1 else ltop}')
            a.label(lend)
        elif self.kind == 'dec':
            dec_entry(a, self.R)
        self.tail(finish, after_loop=loop)
        if fold_dec:
            # no 256-byte iteration: M[-1..-3] are zero, drop their terms
            a.label(lnoloop)
            self.fold = True
            dec_entry(a, self.R, fold=True)
            self.tail(finish)
            self.fold = False

    def tail(self, finish, after_loop=False):
        """Remaining len < 256: binary tree over 8/4/2/1 blocks, then the
        partial block; every leaf knows its rotation statically. finish(r)
        is emitted once per final rotation (for dec after the deferred
        injections)."""
        a = self.a
        t1, t2 = self.cfg.get('gtmp', ('eax', 'r11d'))
        ends = {}

        def leaf_label(n):
            # folded (no loop): n blocks in total, n <= 16; otherwise n mod 16
            key = n if self.fold else n % NSTATE
            if key not in ends:
                ends[key] = a.newlabel(f'fin{key}')
            return ends[key]

        if after_loop:   # whole 256-byte multiples: nothing left
            a.g(f'testq %{self.ln}, %{self.ln}')
            a.g(f'jz {leaf_label(0)}')

        def tree(j, levels):
            if not levels:
                lpart = a.newlabel('part')
                a.g(f'testb $15, %{self.lnb}')
                a.g(f'jnz {lpart}')
                a.g(f'jmp {leaf_label(j)}')
                a.label(lpart)
                # byte mask of the partial block (bzhi index < 16)
                a.g(f'movl %{self.ln32}, %{t1}')
                a.g(f'andl $15, %{t1}')
                a.g(f'movl $-1, %{t2}')
                a.g(f'bzhil %{t1}, %{t2}, %{t2}')
                a.g(f'kmovw %{t2}, %k1')
                self.partial(j, 16 * j, 1)
                a.flush()
                a.g(f'jmp {leaf_label(j + 1)}')
                return
            k = levels[0]
            ldo = a.newlabel('do')
            a.g(f'testb ${16 * k}, %{self.lnb}')
            a.g(f'jnz {ldo}')
            tree(j, levels[1:])          # level skipped: falls through
            a.label(ldo)
            for i in range(k):
                self.block(j + i, 16 * (j + i))
            a.flush()
            tree(j + k, levels[1:])

        tree(0, [8, 4, 2, 1])
        for n in sorted(ends):
            a.label(ends[n])
            if self.kind == 'dec':
                dec_exit(a, self.R, n, fold=self.fold)
            finish(n % NSTATE)

    @property
    def ln32(self):
        m = {'rax': 'eax', 'rbx': 'ebx', 'rcx': 'ecx', 'rdx': 'edx', 'rsi': 'esi', 'rdi': 'edi',
             'r8': 'r8d', 'r9': 'r9d', 'r10': 'r10d', 'r11': 'r11d'}
        return m[self.ln]

    @property
    def lnb(self):
        """Low byte name of the length register."""
        m = {'rax': 'al', 'rbx': 'bl', 'rcx': 'cl', 'rdx': 'dl', 'rsi': 'sil', 'rdi': 'dil',
             'r8': 'r8b', 'r9': 'r9b', 'r10': 'r10b', 'r11': 'r11b'}
        return m[self.ln]
