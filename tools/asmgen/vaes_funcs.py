"""Entry points of a VAES kernel set (see src/asm/README.md for the ABI)."""
from vaes_ir import V, Mem, Asm, MODELS
from vaes_cform import (ROT, S, NSTATE, Phase, absorb_block, rotate_moves, store_state,
                        load_state)
import vaes_packed

C0 = bytes.fromhex('3243f6a8885a308d313198a2e0370734')
C1 = bytes.fromhex('4a4093822299f31d0082efa98ec4e6c8')
TAP = [11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]


def rodata(sid):
    out = ['    HIAE_RODATA', f'hiae_data_label .Lrot_{sid}']
    out.append('    .byte ' + ', '.join(str(b + 16 * l) if False else str(b) for l in range(4) for b in TAP))
    out.append(f'hiae_data_label .Lc01_{sid}')
    out.append('    .byte ' + ', '.join(str(b) for b in C0 + C1))
    out += vaes_packed.rodata(sid)
    return out


class Ctx:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sid = cfg['id']
        model = MODELS[cfg['model']]
        if cfg.get('mover'):   # experiments: e.g. mover=aes:4/shuf:2/width:5
            import copy
            model = copy.deepcopy(model)
            for item in cfg['mover'].split('/'):
                k, v = item.split(':')
                if k == 'width':
                    model.width = int(v)
                else:
                    model.lat[k] = int(v)
        self.a = Asm(model, sched=cfg.get('sched', True))

    def rot_mem(self):
        return Mem(None, 0, 64, 'const', sym=f'.Lrot_{self.sid}')

    def c_mem(self, i):
        return Mem(None, 16 * i, 16, 'const', sym=f'.Lc01_{self.sid}')


def load_rot(c, w=128):
    c.a.load(Mem(None, 0, w // 8, 'const', sym=f'.Lrot_{c.sid}'), ROT, w=w)


def init_core(c, key, nonce):
    """Initialization without S3/S13 injections.

    With messages alternating K0, K1 the injections cancel in pairs: before
    block j, S0 ^ S1 = Z[j-16] ^ Z[j-15] ^ c[j] (Z[k-16] = initial S[k],
    Z[j] = new S0 of block j) with c[2] = K0, c[3..11] = K0^K1, c[12] = K1
    and c[j] = 0 otherwise, and S13 = Z[j-3]. So every block is one XOR and
    two AES rounds; U[0..14] are combinations of C0, C1, K0, K1, N. After
    32 blocks S[k] = Z[16+k] ^ (K0 for odd k, K1 for even k, 3 <= k <= 12).
    Leaves the canonical state in V0..V15 (rot 0)."""
    a = c.a
    k0, k1, n, c0, c1 = V(16), V(17), V(18), V(19), V(24)
    a.load(Mem(key, 0, 16, 'key'), k0)
    a.load(Mem(key, 16, 16, 'key'), k1)
    a.load(Mem(nonce, 0, 16, 'nonce'), n)
    a.load(c.c_mem(0), c0)
    a.load(c.c_mem(1), c1)
    base = {'C0': c0, 'C1': c1, 'K0': k0, 'K1': k1, 'N': n}
    cache = {}
    # V13/V14 are free until blocks 13/14 write them; cached values are dead
    # after block 12.
    spare = [V(25), V(26), V(27), V(28), V(29), V(30), V(13), V(14)]

    def val(syms, dst=None):
        """Register holding the XOR of base symbols (cached)."""
        syms = frozenset(syms)
        if len(syms) == 1:
            return base[next(iter(syms))]
        if syms in cache:
            return cache[syms]
        r = dst if dst is not None else spare.pop(0)
        for sub, reg in list(cache.items()):
            if sub < syms and len(syms - sub) == 1:
                a.xor(base[next(iter(syms - sub))], reg, r)
                break
        else:
            lst = sorted(syms)
            if len(lst) == 2:
                a.xor(base[lst[0]], base[lst[1]], r)
            else:
                sub = val(lst[:-1])
                a.xor(base[lst[-1]], sub, r)
        cache[syms] = r
        return r

    # initial words used directly: S13 (block 0), S14 = 0 (block 1), S15 (block 2, U15)
    S0 = {13: {'K1'}, 14: set(), 15: {'C0', 'C1'}}
    init_words = [{'C0'}, {'K0'}, {'C0'}, {'N'}, set(), {'K0'}, set(), {'C1'}, {'K1'}, set(),
                  {'N', 'K1'}, {'C0'}, {'C1'}, {'K1'}, set(), {'C0', 'C1'}]
    msg = lambda j: 'K0' if j % 2 == 0 else 'K1'
    kreg = lambda j: k0 if j % 2 == 0 else k1

    def corr(j):
        cs = set()
        for i in (j - 13, j - 12, j - 3, j - 2):
            if 0 <= i < 32:
                cs ^= {msg(i)}
        return cs
    zero = V(31)          # S14 = 0 (ROT is loaded after init)
    a.zero(zero)
    s15 = val({'C0', 'C1'}, dst=V(15))
    s13 = k1
    tl = [V(20), V(21), V(22), V(23)]
    for j in range(32):
        if j <= 14:
            u = init_words[j] ^ init_words[j + 1] ^ corr(j)
            ureg = val(u) if u else zero
            t = V(j) if j <= 12 else tl[j % 4]
            a.aesenc(kreg(j), ureg, t)
        else:
            t = tl[j % 4]
            a.xor(V((j + 1) % 16), V(j % 16), t)   # U15 uses S15 via V15
            a.aesenc(kreg(j), t, t)
        prev = {0: s13, 1: zero, 2: s15}.get(j, V((j + 13) % 16))
        a.aesenc(t, prev, V(j % 16))
        if j == 14:
            pass
        if j == 0:
            pass
    # V15 must hold S15 until block 15 reads it: block 15 is the first to
    # write V15, and U15 = V15 ^ V0 needs S15 there.
    for k in range(3, 13):
        a.xor(k0 if k % 2 else k1, V(k), V(k))
    a.flush()


def length_block(c, ad_len, msg_len, dst, gtmp):
    """dst = LE64(ad_len * 8) || LE64(msg_len * 8); msg_len None = 0."""
    a = c.a
    a.g(f'leaq (,%{ad_len},8), %{gtmp}')
    a.g(f'vmovq %{gtmp}, {dst.x}')
    if msg_len is not None:
        a.g(f'leaq (,%{msg_len},8), %{gtmp}')
        a.g(f'vpinsrq $1, %{gtmp}, {dst.x}, {dst.x}')


def finalize_core(c, lreg, tag):
    """32 absorbs of the length block L without injections: S0 ^ S1 =
    Z[j-16] ^ Z[j-15], plus L at blocks 2 and 12; the tag is the XOR of the
    last sixteen new words (the residual injections cancel)."""
    a = c.a
    tl = [V(20), V(21), V(22), V(23)]
    for j in range(32):
        t = tl[j % 4]
        if j in (2, 12):
            a.mov(V(j % 16), t)
            a.tern(0x96, lreg, V((j + 1) % 16), t)
        else:
            a.xor(V((j + 1) % 16), V(j % 16), t)
        a.aesenc(lreg, t, t)
        a.aesenc(t, V((j + 13) % 16), V(j % 16))
    # XOR of Z16..Z31 (V0..V15); the last words finish last
    order = [V(k) for k in range(13)]
    acc = []
    while len(order) > 1:
        nxt = []
        for i in range(0, len(order) - 1, 2):
            a.xor(order[i + 1], order[i], order[i])
            nxt.append(order[i])
        if len(order) % 2:
            nxt.append(order[-1])
        order = nxt
    r = order[0]
    a.tern(0x96, V(14), V(13), r)
    a.xor(V(15), r, r)
    a.store(r, Mem(tag, 0, 16, 'tag'))
    a.flush()


def ret(c, frame=False):
    if frame:
        c.a.g('movq %rbp, %rsp')
        c.a.g('popq %rbp')
    c.a.g('vzeroupper')
    c.a.g('ret')


def frame_enter(c):
    """64-byte aligned 256-byte scratch frame at (%rsp) for the packed path."""
    c.a.g('pushq %rbp')
    c.a.g('movq %rsp, %rbp')
    c.a.g('subq $256, %rsp')
    c.a.g('andq $-64, %rsp')


def func(c, name, body):
    a = c.a
    sym = f'hiae_k_{c.sid}_{name}'
    a.raw(f'hiae_func {sym}')
    body()
    a.raw(f'hiae_endfunc {sym}')
    a.raw('')


# ---------------------------------------------------------------- API functions


def gen_init(c):
    def body():
        init_core(c, 'rsi', 'rdx')
        store_state(c.a, 'rdi', 0)
        ret(c)
    func(c, 'init', body)


def api_phase(c, kind, src, dst, ln, gtmp):
    """Load state, run the phase, store the state from every leaf."""
    a = c.a
    lzero = a.newlabel('zero')
    a.g(f'testq %{ln}, %{ln}')
    a.g(f'jz {lzero}')
    if kind != 'absorb':
        load_rot(c, 128)   # widened inside the packed path only (no 512-bit op on short paths)
    if c.cfg.get('packed_' + kind):
        vaes_packed.api_bulk(c, kind, src, dst, ln, gtmp)
    load_state(a, 'rdi')

    def finish(r):
        store_state(a, 'rdi', r)
        ret(c)
    Phase(a, kind, src, dst, ln, cfg=dict(c.cfg, gtmp=gtmp)).emit(finish)
    a.label(lzero)
    ret(c)


def gen_absorb(c):
    func(c, 'absorb', lambda: api_phase(c, 'absorb', 'rsi', None, 'rdx', ('eax', 'r11d')))


def gen_enc(c):
    func(c, 'enc', lambda: api_phase(c, 'enc', 'rdx', 'rsi', 'rcx', ('eax', 'r11d')))


def gen_dec(c):
    func(c, 'dec', lambda: api_phase(c, 'dec', 'rdx', 'rsi', 'rcx', ('eax', 'r11d')))


def gen_finalize(c):
    def body():
        a = c.a
        load_state(a, 'rdi')
        L = V(18)
        length_block(c, 'rsi', 'rdx', L, 'rax')
        finalize_core(c, L, 'rcx')
        ret(c)
    func(c, 'finalize', body)


def fused_phase(c, kind, src, dst, ln, gtmp, done):
    """Phase on register state; every leaf rotates back to canonical order."""
    a = c.a

    def finish(r):
        rotate_moves(a, r, V(30))
        a.flush()
        a.g(f'jmp {done}')
    if c.cfg.get('packed_' + kind):
        vaes_packed.fused_bulk(c, kind, src, dst, ln, gtmp)
    Phase(a, kind, src, dst, ln, cfg=dict(c.cfg, gtmp=gtmp)).emit(finish)


def gen_aead(c, kind):
    """seal / open: key=rdi nonce=rsi ad=rdx ad_len=rcx src=r8 dst=r9
    len=8(%rsp) tag=16(%rsp)."""
    name = 'seal' if kind == 'enc' else 'open'
    frame = bool(c.cfg.get('packed_absorb') or c.cfg.get('packed_' + kind))

    def body():
        a = c.a
        a.g('movq 8(%rsp), %r10')
        a.g('movq 16(%rsp), %r11')
        if frame:
            frame_enter(c)
        init_core(c, 'rdi', 'rsi')
        load_rot(c, 128)
        ldone = a.newlabel('addone')
        a.g('movq %rcx, %rax')
        a.g('testq %rax, %rax')
        a.g(f'jz {ldone}')
        fused_phase(c, 'absorb', 'rdx', None, 'rax', ('edi', 'esi'), ldone)
        a.label(ldone)
        mdone = a.newlabel('msgdone')
        a.g('movq %r10, %rax')
        a.g('testq %rax, %rax')
        a.g(f'jz {mdone}')
        fused_phase(c, kind, 'r8', 'r9', 'rax', ('edi', 'edx'), mdone)
        a.label(mdone)
        L = V(18)
        length_block(c, 'rcx', 'r10', L, 'rax')
        finalize_core(c, L, 'r11')
        ret(c, frame)
    func(c, name, body)


def gen_mac(c):
    """mac: key=rdi nonce=rsi data=rdx len=rcx tag=r8."""
    frame = bool(c.cfg.get('packed_absorb'))

    def body():
        a = c.a
        if frame:
            frame_enter(c)
        init_core(c, 'rdi', 'rsi')
        ldone = a.newlabel('macdone')
        a.g('movq %rcx, %rax')
        a.g('testq %rax, %rax')
        a.g(f'jz {ldone}')
        fused_phase(c, 'absorb', 'rdx', None, 'rax', ('edi', 'esi'), ldone)
        a.label(ldone)
        L = V(18)
        length_block(c, 'rcx', None, L, 'rax')
        finalize_core(c, L, 'r8')
        ret(c, frame)
    func(c, 'mac', body)


def generate(cfg):
    c = Ctx(cfg)
    gen_init(c)
    gen_absorb(c)
    gen_enc(c)
    gen_dec(c)
    gen_finalize(c)
    gen_aead(c, 'enc')
    gen_aead(c, 'dec')
    gen_mac(c)
    body = c.a.text()
    head = [f'/* Generated by tools/asmgen/gen_vaes.py ({cfg["id"]}); do not edit.',
            ' *', f' * {cfg["desc"]}', ' */', '#include "../hiae_asm.h"', '#if HIAE_ASM_X86_64', '']
    tail = rodata(cfg['id']) + ['', '#endif', 'HIAE_ASM_FILE_END', '']
    return '\n'.join(head) + body + '\n'.join(tail)
