#!/usr/bin/env python3
"""Generate the HiAE AES-NI kernel sets (src/asm/x86_64/hiae_aesni_<set>.S).

usage: gen_aesni.py [--outdir DIR] [--stats] [SET ...]

Writes DIR/x86_64/hiae_aesni_<set>.S (default DIR: src/asm of this
repository). Each set is one file with the functions of src/asm/README.md:
init, absorb, enc, dec, finalize and the fused seal, open and mac. The sets
differ in machine model (instruction scheduling), register layout of the
sixteen state words, instruction selection and XOR formulation; see SETS.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aesni_core import SKX, ZEN3, GENERIC  # noqa: E402
from aesni_hiae import StateRegion, Layout, Policy  # noqa: E402
from aesni_core import ConstPool  # noqa: E402

TAIL_BITS = (128, 64, 32, 16)

# Generator options (the defaults produce the committed files; --opt KEY=VALUE is for
# experiments only and makes `make check-asm` fail on purpose).
OPT = {
    "lookahead": "1",          # bulk loops: priorities include the next iteration (phantom blocks)
    "order": "height",         # list-scheduling priority: height | program | chain
    "skx_dec_x": "tern",       # SKX decryption XOR grouping: tern | tern3 | chain | use
    "skx_fp_chain": "1",       # SKX: last XOR into the AES input as vxorps
    "skx_wlag": "0",           # SKX decryption: emit A(S13)^K this many blocks later
    "zen3_dec": "lan:tern:1",  # Zen 3/generic decryption: layout:grouping:load_once
    "zen3_wlag": "2",          # Zen 3/generic decryption: W round lag (blocks)
    "init_order": "height",    # initialization: scheduling priority
    "skx_init_split": "1",     # SKX initialization: blocks with S0' = AESENC(S13, 0) ^ T
    "skx_init_reuse": "0",     # SKX initialization: derive repeated A(x) with XORs
    "init_window": "32",       # SKX initialization: lookahead window (blocks; 16-register sets use 3)
    "init_pin": "0",           # initialization: X/T in the slot register, inputs as operands
    "z_init_pin": "0",         # same for the 16-register sets
    "z_init_window": "3",      # 16-register sets: initialization lookahead window
    "z_init_split": "0",       # 16-register sets: split first rounds of the initialization
    "z_init_reuse": "0",       # 16-register sets: derive repeated A(x) with XORs
    "z_init_order": "program",  # 16-register sets: initialization scheduling priority
    "skx_init_layout": "skx",  # SKX initialization layout: id (identity) | skx (lanes, keys in xmm14/15)
}


class Phase:
    """Layout and policies of one phase type (AD/MAC data, encryption, decryption)."""

    def __init__(self, layout, bulk, tail=None):
        self.layout = layout
        self.bulk = bulk
        self.tail = tail or bulk


class KernelSet:
    def __init__(self, ident, model, regs, lowregs, masked, phases, init_pol, fin_pol,
                 init_layout, fin_layout, doc):
        self.id = ident
        self.model = model
        self.regs = regs
        self.lowregs = lowregs
        self.masked = masked
        self.ph = phases  # 'absorb', 'enc', 'dec'
        self.init_pol = init_pol
        self.fin_pol = fin_pol
        self.init_layout = init_layout
        self.fin_layout = fin_layout
        self.doc = doc
        self.consts = ConstPool(f".Lhiae_{ident}_c")
        self.nlabel = 0
        self.stats = []
        self.temps = None
        self.window = 3 if model.nregs == 32 else 1
        self.reserve = 0
        self.temp_window = None if model.nregs == 32 else 0
        self.lookahead = OPT["lookahead"] == "1"
        self.order = OPT["order"]

    # -------------- helpers --------------
    def label(self, tag):
        self.nlabel += 1
        return f".Lhiae_{self.id}_{tag}{self.nlabel}"

    def sym(self, name):
        return f"hiae_k_{self.id}_{name}"

    def _sr(self, name, q, state_reg, layout, pol):
        self.temps = layout.temps if name not in ("init", "final") else self.init_layout.temps
        return StateRegion(self, name, q, state_reg, layout=layout, policy=pol)

    def _lower(self, sr, extra=()):
        lines = sr.lower(extra)
        self.stats.append((sr.R.name, sr.R.cycles, len(lines), sr.R.nmoves, sr.R.relaxed))
        return lines

    @staticmethod
    def mem_words(layout):
        return any(layout.home(k, q) is None for k in range(16) for q in range(16))

    # -------------- regions --------------
    def r_init(self, key, nonce, state_reg, end_layout):
        pol = self.init_pol
        if OPT["init_pin"] == "1" or (not self.model.evex and OPT["z_init_pin"] == "1"):
            import copy
            pol = copy.copy(pol)
            pol.pin_xt, pol.pin_inputs = True, False
        lay = self.init_layout
        keyregs = None
        if self.model.evex and OPT["skx_init_layout"] == "skx":
            lay = self.ph["enc"].layout
            keyregs = (14, 15)
        sr = self._sr("init", 0, state_reg, lay, pol)
        sr.order = OPT["init_order"] if self.model.evex else OPT["z_init_order"]
        sr.window = int(OPT["init_window"]) if self.model.evex else int(OPT["z_init_window"])
        R = sr.R
        pre = []
        if keyregs:
            k0, k1 = R.live(keyregs[0], "K0"), R.live(keyregs[1], "K1")
            pre = [f"    vmovdqu 0(%{key}), %xmm{keyregs[0]}", f"    vmovdqu 16(%{key}), %xmm{keyregs[1]}"]
            self.temps = [r for r in lay.temps if r not in keyregs]
        else:
            k0 = R.mem(f"0(%{key})", "K0")
            k1 = R.mem(f"16(%{key})", "K1")
        n = R.mem(f"0(%{nonce})", "N")
        c0, c1, z = R.const(C0), R.const(C1), R.zero()
        sr.start_values([c0, k0, c0, n, z, k0, z, c1, k1, z, R.xor(n, k1), c0, c1, k1, z,
                         R.const(C0 ^ C1)])
        for i in range(32):
            sr.block("absorb", k0 if i % 2 == 0 else k1)
        if end_layout is None:
            sr.finish_canonical()
            return pre + self._lower(sr)
        sr.finish_layout()
        return pre + self._lower(sr) + self.convert(lay, 0, end_layout, 0, state_reg)

    def r_final(self, start_layout, state_reg, lreg, tag_addr):
        pre = []
        if start_layout is not None:
            pre = self.convert(start_layout, 0, self.fin_layout, 0, state_reg)
        pol = self.fin_pol
        if start_layout is not None and pol.split:
            # all 16 registers hold state words: no room for the split rounds
            import copy
            pol = copy.copy(pol)
            pol.split = 0
        sr = self._sr("final", 0, state_reg, self.fin_layout, pol)
        R = sr.R
        if start_layout is None:
            sr.start_canonical()
        else:
            sr.start_layout()
        L = R.live(lreg, "L") if isinstance(lreg, int) else R.mem(lreg, "L")
        for _ in range(32):
            sr.block("absorb", L)
        terms = []
        for b, p in sr.slots:
            terms.append(b)
            terms.extend(p)
        late = [sr.slots[k][0] for k in (13, 14, 15)]  # the newest words go last
        R.store(R.xor(*terms, late=late), tag_addr)
        return pre + self._lower(sr)

    def r_blocks(self, mode, ph, q, n, src, dst, state_reg, pol):
        sr = self._sr(f"{mode}{n}@{q}", q, state_reg, ph.layout, pol)
        sr.start_layout()
        R = sr.R
        for i in range(n):
            off = 16 * i if n == 16 else 16 * (q + i)
            inp = R.mem(f"{off}(%{src})", f"in{i}")
            if mode == "absorb":
                sr.block(mode, inp)
            else:
                sr.block(mode, inp, f"{off}(%{dst})", war=[inp])
        sr.finish_layout()
        if n == 16 and self.lookahead:
            # phantom continuation: priorities see the next iteration's critical paths
            R.phantom = True
            for i in range(16):
                inp = R.mem(f"{256 + 16 * i}(%{src})", f"ph{i}")
                if mode == "absorb":
                    sr.block(mode, inp)
                else:
                    sr.block(mode, inp, f"{256 + 16 * i}(%{dst})", war=[inp])
            R.phantom = False
        return self._lower(sr)

    def r_partial(self, mode, ph, q, state_reg, pin, pout, mask_addr=None):
        sr = self._sr(f"{mode}p@{q}", q, state_reg, ph.layout, ph.tail)
        sr.start_layout()
        R = sr.R
        P = R.live(pin, "P")
        partial = None
        if mode == "dec":
            partial = ("maskz",) if self.masked else ("and", R.mem(mask_addr, "keep"))
        out = sr.block(mode, P, partial=partial)
        sr.finish_layout()
        return self._lower(sr, [(out, pout)] if out is not None else [])

    def r_prologue(self, layout, state_reg):
        return self.convert(None, 0, layout, 0, state_reg)

    def r_store(self, layout, q, state_reg):
        return self.convert(layout, q, None, 0, state_reg)

    def r_rebase(self, layout, q, state_reg, to_layout=None):
        return self.convert(layout, q, to_layout or layout, 0, state_reg)

    # -------------- layout conversion --------------
    def convert(self, src, qs, dst, qd, base, keep=()):
        """Moves the sixteen words from layout src at phase qs to layout dst at phase qd.
        A layout of None means memory at the canonical positions of phase 0. keep:
        registers holding other live values (not used as scratch)."""
        def loc(lay, q, k):
            if lay is None:
                return ("m", k)
            r = lay.home(k, q)
            return ("r", r) if r is not None else ("m", (q + k) % 16)
        S = [loc(src, qs, k) for k in range(16)]
        D = [loc(dst, qd, k) for k in range(16)]
        busy = {s[1] for s in S if s[0] == "r"} | set(keep)
        free = [r for r in self.regs if r < 16 and r not in busy] + \
               [r for r in self.regs if r >= 16 and r not in busy]
        out = []
        cur = {}  # k -> current register (after memory reads)
        for k in range(16):
            if S[k][0] == "m" and S[k] != D[k]:
                r = free.pop(0)
                out.append(f"    {self.mov_mnem(r)} {16 * S[k][1]}(%{base}), %xmm{r}")
                cur[k] = r
            elif S[k][0] == "r":
                cur[k] = S[k][1]
        for k in range(16):
            if D[k][0] == "m" and S[k] != D[k]:
                r = cur[k]
                out.append(f"    {self.mov_mnem(r)} %xmm{r}, {16 * D[k][1]}(%{base})")
        moves = [(cur[k], D[k][1]) for k in range(16) if D[k][0] == "r"]
        pend = {d: s for s, d in moves if s != d}
        alldst = {d for _, d in moves} | set(keep)
        deferred = []
        while pend:
            srcs = set(pend.values())
            ready = [d for d in pend if d not in srcs]
            if ready:
                d = ready[0]
                s = pend.pop(d)
                out.append(f"    {self.mov_mnem(s, d)} %xmm{s}, %xmm{d}")
                continue
            d, s = next(iter(pend.items()))
            scr = next((r for r in self.regs if r not in alldst and r not in srcs
                        and (r < 16 or self.model.evex)), None)
            if scr is not None:
                out.append(f"    {self.mov_mnem(s, scr)} %xmm{s}, %xmm{scr}")
                pend = {dd: (scr if ss == s else ss) for dd, ss in pend.items()}
            else:  # no register: break the cycle through the red zone
                slot = -32 - 16 * len(deferred)
                out.append(f"    {self.mov_mnem(s)} %xmm{s}, {slot}(%rsp)")
                waiting = [dd for dd, ss in pend.items() if ss == s]
                for dd in waiting:
                    del pend[dd]
                deferred.append((slot, waiting))
        for slot, waiting in deferred:
            for dd in waiting:
                out.append(f"    {self.mov_mnem(dd)} {slot}(%rsp), %xmm{dd}")
        return out

    def _finish_moves(self, pend):
        out = []
        pend = dict(pend)
        while pend:
            srcs = set(pend.values())
            ready = [d for d in pend if d not in srcs]
            if not ready:
                raise RuntimeError("nested move cycle")
            d = ready[0]
            s = pend.pop(d)
            out.append(f"    {self.mov_mnem(s, d)} %xmm{s}, %xmm{d}")
        return out

    @staticmethod
    def mov_mnem(*regs):
        hi = any(r >= 16 for r in regs)
        if len(regs) == 2:
            return "vmovdqa64" if hi else "vmovdqa"
        return "vmovdqu64" if hi else "vmovdqu"

    # -------------- partial block I/O --------------
    def pload(self, src_expr, preg):
        """Exact-length load of r11d (1..15) bytes into xmm preg, zero padded."""
        if self.masked:
            return [f"    vmovdqu8 {src_expr}, %xmm{preg}{{%k1}}{{z}}"]
        return [f"    lea {src_expr}, %r10",
                f"    call {self.helper('ldp')}",
                f"    vmovq %rax, %xmm{preg}",
                f"    vpinsrq $1, %rdx, %xmm{preg}, %xmm{preg}"]

    def pstore(self, dst_expr, preg):
        if self.masked:
            return [f"    vmovdqu8 %xmm{preg}, {dst_expr}{{%k1}}"]
        return [f"    lea {dst_expr}, %r10",
                f"    vmovq %xmm{preg}, %rax",
                f"    vpextrq $1, %xmm{preg}, %rdx",
                f"    call {self.helper('stp')}"]

    def helper(self, name):
        return f".Lhiae_{self.id}_{name}"

    def pmask_setup(self, len32):
        """r11d = len % 16 (and %k1 = its byte mask on AVX-512BW)."""
        return [f"    mov %{len32}, %r11d", "    and $15, %r11d"]

    def helpers(self):
        if self.masked:
            return []
        ldp, stp = self.helper("ldp"), self.helper("stp")
        return [
            "/* Exact-length partial block I/O (1..15 bytes, length in r11d, pointer in r10).",
            " * ldp: rdx:rax <- bytes, zero padded; stp: bytes of rdx:rax -> memory.",
            " * Overlapping in-bounds accesses; clobber rax, rcx, rdx. */",
            "    .p2align 4",
            f"{ldp}:",
            "    cmp $8, %r11d",
            "    jb 1f",
            "    mov (%r10), %rax",
            "    mov -8(%r10,%r11), %rdx",
            "    lea (,%r11,8), %ecx",
            "    neg %ecx",
            "    add $127, %ecx",
            "    shr %cl, %rdx",
            "    shr $1, %rdx",
            "    ret",
            "1:  xor %edx, %edx",
            "    cmp $4, %r11d",
            "    jb 2f",
            "    mov (%r10), %eax",
            "    mov -4(%r10,%r11), %edx",
            "    lea -32(,%r11,8), %ecx",
            "    shl %cl, %rdx",
            "    or %rdx, %rax",
            "    xor %edx, %edx",
            "    ret",
            "2:  cmp $2, %r11d",
            "    jb 3f",
            "    movzwl (%r10), %eax",
            "    movzwl -2(%r10,%r11), %edx",
            "    lea -16(,%r11,8), %ecx",
            "    shl %cl, %edx",
            "    or %edx, %eax",
            "    xor %edx, %edx",
            "    ret",
            "3:  movzbl (%r10), %eax",
            "    ret",
            "    .p2align 4",
            f"{stp}:",
            "    cmp $8, %r11d",
            "    jb 1f",
            "    mov %rax, (%r10)",
            "    lea -64(,%r11,8), %ecx",
            "    shrd %cl, %rdx, %rax",
            "    mov %rax, -8(%r10,%r11)",
            "    ret",
            "1:  cmp $4, %r11d",
            "    jb 2f",
            "    mov %eax, (%r10)",
            "    lea -32(,%r11,8), %ecx",
            "    shr %cl, %rax",
            "    mov %eax, -4(%r10,%r11)",
            "    ret",
            "2:  cmp $2, %r11d",
            "    jb 3f",
            "    mov %ax, (%r10)",
            "    lea -16(,%r11,8), %ecx",
            "    shr %cl, %eax",
            "    mov %ax, -2(%r10,%r11)",
            "    ret",
            "3:  mov %al, (%r10)",
            "    ret",
        ]

    # -------------- data phases --------------
    def phase(self, mode, ph, src, dst, len_reg, len32, len8, cnt, state_reg, fin):
        """Bulk loop + tail tree. fin(q) -> lines that end the phase at phase q
        (must end with a jump or ret)."""
        out = []
        tail = self.label("tail")
        loop = self.label("loop")
        out += [f"    mov %{len_reg}, %{cnt}", f"    shr $8, %{cnt}", f"    jz {tail}",
                "    .p2align 5", f"{loop}:"]
        out += self.r_blocks(mode, ph, 0, 16, src, dst, state_reg, ph.bulk)
        out += [f"    add $256, %{src}"]
        if mode != "absorb":
            out += [f"    add $256, %{dst}"]
        out += [f"    dec %{cnt}", f"    jnz {loop}", f"{tail}:"]
        out += self.pmask_setup(len32)
        out += [f"    and $255, %{len32}"]
        fins = {q: self.label(f"fin{q}_") for q in range(16)}
        leaves = []

        def rec(q, bits):
            if not bits:
                leaves.append(q)
                out.extend(self.leaf(mode, ph, q, src, dst, state_reg, fins))
                return
            b = bits[0]
            take = self.label("t")
            # the shorter remainder falls through (fewer taken branches for short messages)
            out.extend([f"    test ${b}, %{len8}", f"    jnz {take}"])
            rec(q, bits[1:])
            out.append(f"{take}:")
            out.extend(self.r_blocks(mode, ph, q, b // 16, src, dst, state_reg, ph.tail))
            rec(q + b // 16, bits[1:])

        rec(0, TAIL_BITS)
        for q in range(16):
            out.append(f"{fins[q]}:")
            out.extend(fin(q))
        return out

    def leaf(self, mode, ph, q, src, dst, state_reg, fins):
        out = ["    test %r11d, %r11d", f"    jz {fins[q]}"]
        if self.masked:  # byte mask of the partial block in %k1
            out += ["    mov $0xffff, %eax", "    bzhi %r11d, %eax, %eax", "    kmovw %eax, %k1"]
        pin, pout = ph.layout.free(q), ph.layout.free(q + 1)
        out += self.pload(f"{16 * q}(%{src})", pin)
        mask = None
        if mode == "dec" and not self.masked:
            out += [f"    lea {self.helper('keep')}+16(%rip), %rax", "    sub %r11, %rax"]
            mask = "(%rax)"
        out += self.r_partial(mode, ph, q, state_reg, pin, pout, mask)
        if mode != "absorb":
            out += self.pstore(f"{16 * q}(%{dst})", pout)
        out += [f"    jmp {fins[(q + 1) % 16]}"]
        return out

    # -------------- functions --------------
    def f_init(self):
        out = self.begin("init")
        out += self.r_init("rsi", "rdx", "rdi", None)
        return out + self.end("init")

    def f_final(self):
        out = self.begin("finalize")
        out += ["    shl $3, %rsi", "    shl $3, %rdx", "    vmovq %rsi, %xmm15",
                "    vpinsrq $1, %rdx, %xmm15, %xmm15"]
        out += self.lenblock_spill(15)
        out += self.r_final(None, "rdi", self.lenblock_ref(15), "(%rcx)")
        return out + self.end("finalize")

    def f_crypt(self, mode):
        name = {"absorb": "absorb", "enc": "enc", "dec": "dec"}[mode]
        ph = self.ph[mode]
        out = self.begin(name)
        if mode == "absorb":
            src, dst, ln, l32, l8 = "rsi", None, "rdx", "edx", "dl"
        else:
            dst, src, ln, l32, l8 = "rsi", "rdx", "rcx", "ecx", "cl"
        out += self.r_prologue(ph.layout, "rdi")

        def fin(q):
            return self.r_store(ph.layout, q, "rdi") + ["    ret"]

        out += self.phase(mode, ph, src, dst, ln, l32, l8, "rax", "rdi", fin)
        return out + self.end(name, ret=False)

    def f_fused(self, kind):
        """seal / open: (key, nonce, ad, ad_len, src, dst, len, tag); mac: (key, nonce, data, len, tag)."""
        mode = {"seal": "enc", "open": "dec", "mac": "absorb"}[kind]
        ph = self.ph[mode]
        lay = ph.layout
        frame = 264 if self.mem_words(lay) else 0
        base = "rsp" if frame else "rsp"
        out = self.begin(kind)
        if frame:
            out += [f"    sub ${frame}, %rsp"]
        out += self.r_init("rdi", "rsi", base, lay)
        fin_l = self.label("final")
        msg_l = self.label("msg")
        if kind == "mac":
            out += ["    mov %rcx, %rdi"]  # data length (bytes)

            def fin(q):
                return self.r_rebase(lay, q, base) + [f"    jmp {fin_l}"]

            out += ["    test %rcx, %rcx", f"    jz {fin_l}"]
            out += self.phase("absorb", ph, "rdx", None, "rcx", "ecx", "cl", "rax", base, fin)
            L = lay.free(0)
            out += [f"{fin_l}:", "    shl $3, %rdi", f"    vmovq %rdi, %xmm{L}"]
            out += self.lenblock_spill(L)
            out += self.r_final(lay, base, self.lenblock_ref(L), "(%r8)")
        else:
            out += ["    mov %rcx, %rdi", f"    mov {frame + 8}(%rsp), %rsi"]

            def fin_ad(q):
                return self.r_rebase(lay, q, base) + [f"    jmp {msg_l}"]

            def fin_msg(q):
                return self.r_rebase(lay, q, base) + [f"    jmp {fin_l}"]

            out += ["    test %rcx, %rcx", f"    jz {msg_l}"]
            out += self.phase("absorb", ph, "rdx", None, "rcx", "ecx", "cl", "rax", base, fin_ad)
            out += [f"{msg_l}:", "    mov %rsi, %rcx", "    test %rcx, %rcx", f"    jz {fin_l}"]
            out += self.phase(mode, ph, "r8", "r9", "rcx", "ecx", "cl", "rax", base, fin_msg)
            L = lay.free(0)
            out += [f"{fin_l}:", "    shl $3, %rdi", "    shl $3, %rsi", f"    vmovq %rdi, %xmm{L}",
                    f"    vpinsrq $1, %rsi, %xmm{L}, %xmm{L}", f"    mov {frame + 16}(%rsp), %rax"]
            out += self.lenblock_spill(L)
            out += self.r_final(lay, base, self.lenblock_ref(L), "(%rax)")
        if frame:
            out += [f"    add ${frame}, %rsp"]
        return out + self.end(kind)

    def lenblock_spill(self, reg):
        """The length block lives in the red zone (the finalization uses all 16
        AES-capable registers for state words)."""
        return [f"    vmovdqu %xmm{reg}, -16(%rsp)"]

    def lenblock_ref(self, reg):
        return "-16(%rsp)"

    def begin(self, name):
        return ["", f"hiae_func {self.sym(name)}"]

    def end(self, name, ret=True):
        return (["    ret"] if ret else []) + [f"hiae_endfunc {self.sym(name)}"]

    # -------------- file --------------
    def render(self):
        body = []
        body += self.f_init()
        body += self.f_crypt("absorb")
        body += self.f_crypt("enc")
        body += self.f_crypt("dec")
        body += self.f_final()
        body += self.f_fused("seal")
        body += self.f_fused("open")
        body += self.f_fused("mac")
        head = [f"/* Generated by tools/asmgen/gen_aesni.py; edit the generator, then regenerate.",
                " *"] + [f" * {l}" if l else " *" for l in self.doc.splitlines()] + [" */",
                '#include "../hiae_asm.h"', "", "#if HIAE_ASM_X86_64", "    HIAE_TEXT"]
        tail = [""] + self.helpers() + ["", "    HIAE_RODATA"]
        if not self.masked:
            tail += ["    .p2align 4", f"{self.helper('keep')}:",
                     "    .byte " + ", ".join(["0xff"] * 16), "    .byte " + ", ".join(["0x00"] * 16)]
        tail += self.consts.emit()
        tail += ["#endif", "HIAE_ASM_FILE_END", ""]
        return "\n".join(head + body + tail)


C0 = int.from_bytes(bytes.fromhex("3243f6a8885a308d313198a2e0370734"), "little")
C1 = int.from_bytes(bytes.fromhex("4a4093822299f31d0082efa98ec4e6c8"), "little")


# --------------------------------------------------------------------------
# Layouts
# --------------------------------------------------------------------------

def skx_layout():
    """AVX-512VL registers: S13..S15 (AES inputs) in xmm0-3 by slot, all other words in
    xmm16-31 by slot; temporaries in xmm4-15."""
    lay = Layout("skx", lambda k, p, q: p % 4 if k >= 13 else 16 + p)
    lay.temps = list(range(4, 16))
    lay.free = lambda q: 15
    return lay


def lanes_layout():
    """16 registers: S9..S15 in xmm0-7 by slot (mod 8), S3..S8 in memory, S0..S2 in
    xmm8-11 (mod 4); temporaries xmm12-15."""
    def fn(k, p, q):
        if k >= 9:
            return p % 8
        if k >= 3:
            return None
        return 8 + p % 4
    lay = Layout("lanes", fn)
    lay.temps = [12, 13, 14, 15]
    lay.free = lambda q: 15
    return lay


def borrow_layout():
    """16 registers, word in slot p in xmm(p); for each group of four blocks the two
    words S7, S8 of the group's first block (idle for the four blocks) live in memory
    and their registers serve as temporaries."""
    def fn(k, p, q):
        g = q - q % 4
        if (p - g) % 16 in (7, 8):
            return None
        return p
    lay = Layout("borrow", fn)
    lay.temps = []
    lay.free = lambda q: ((q - q % 4) + 7) % 16
    return lay


def identity_layout():
    """Word in slot p in xmm(p): initialization and finalization run in place in 16
    registers (X, T and the new word reuse the register of S0)."""
    lay = Layout("identity", lambda k, p, q: p)
    lay.temps = []
    lay.free = lambda q: None
    return lay


def make_sets():
    sets = {}
    skx = skx_layout()
    pol_enc = Policy(y_eager=True, e_eager=True, x="use")
    pol_dec = Policy(y_eager=True, e_eager=False, x=OPT["skx_dec_x"],
                     fp_chain=OPT["skx_fp_chain"] == "1", wlag=float(OPT["skx_wlag"]))
    pol_abs = Policy(y_eager=True, e_eager=True, x="use")
    pol_init = Policy(y_eager=False, e_eager=False, x="use", aes_reuse=OPT["skx_init_reuse"] == "1",
                      split=int(OPT["skx_init_split"]))
    pol_fin = Policy(y_eager=False, e_eager=False, x="use", split=3)
    sets["aesni_skylake_avx512"] = KernelSet(
        "aesni_skylake_avx512", SKX, list(range(32)), list(range(16)), True,
        {"absorb": Phase(skx, pol_abs), "enc": Phase(skx, pol_enc), "dec": Phase(skx, pol_dec)},
        pol_init, pol_fin,
        identity_layout(), identity_layout(),
        "Skylake-SP / Cascade Lake / Cooper Lake (HIAE_UARCH_SKX): AES-NI with AVX-512F/VL/BW.\n"
        "AES operands in xmm0-15 (VEX), the other state words in xmm16-31, vpternlogq for\n"
        "three-input XORs, masked byte loads/stores for partial blocks.")
    bor = borrow_layout()
    lan = lanes_layout()
    pz_enc = Policy(y_eager=True, e_eager=True, x="use", load_once=True)
    zdx = OPT["zen3_dec"].split(":")
    pz_dec = Policy(y_eager=True, e_eager=zdx[1] == "use", x=zdx[1], load_once=zdx[2] == "1",
                    wlag=float(OPT["zen3_wlag"]))
    zdec_lay = {"lan": None, "bor": None}
    pz_abs = Policy(y_eager=True, e_eager=True, x="use", load_once=True)
    pz_init = Policy(y_eager=False, e_eager=False, x="use",
                     aes_reuse=OPT["z_init_reuse"] == "1", split=int(OPT["z_init_split"]))
    pz_fin = Policy(y_eager=False, e_eager=False, x="use")
    sets["aesni_znver3"] = KernelSet(
        "aesni_znver3", ZEN3, list(range(16)), list(range(16)), False,
        {"absorb": Phase(bor, pz_abs), "enc": Phase(bor, pz_enc),
         "dec": Phase(lan if zdx[0] == "lan" else bor, pz_dec)},
        pz_init, pz_fin, identity_layout(), identity_layout(),
        "Zen 3 (HIAE_UARCH_ZEN3): AES-NI + AVX, 16 vector registers, two AES units,\n"
        "one 128-bit store per cycle.")
    sets["aesni_generic"] = KernelSet(
        "aesni_generic", GENERIC, list(range(16)), list(range(16)), False,
        {"absorb": Phase(bor, pz_abs), "enc": Phase(bor, pz_enc), "dec": Phase(lan, pz_dec)},
        pz_init, pz_fin, identity_layout(), identity_layout(),
        "Other AES-NI + AVX cores (HIAE_UARCH_UNKNOWN): VEX only, 16 vector registers.")
    return sets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default=None)
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--opt", action="append", default=[], help="KEY=VALUE (experiments)")
    ap.add_argument("sets", nargs="*")
    a = ap.parse_args()
    for kv in a.opt:
        k, v = kv.split("=", 1)
        if k not in OPT:
            ap.error(f"unknown option {k}")
        OPT[k] = v
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    outdir = a.outdir or os.path.join(root, "src", "asm")
    sets = make_sets()
    names = a.sets or list(sets)
    os.makedirs(os.path.join(outdir, "x86_64"), exist_ok=True)
    for n in names:
        ks = sets[n]
        text = ks.render()
        path = os.path.join(outdir, "x86_64", f"hiae_{n}.S")
        with open(path, "w", newline="\n") as fh:
            fh.write(text)
        if a.stats:
            seen = set()
            for name, cyc, nl, nmv, rel in ks.stats:
                if name in seen:
                    continue
                seen.add(name)
                if "@" not in name or "16@" in name or nmv or rel:
                    print(f"{n:16} {name:14} {cyc:5} cycles {nl:5} lines {nmv:3} moves"
                          f"{' RELAXED' if rel else ''}", file=sys.stderr)


if __name__ == "__main__":
    main()
