"""HiAE data path on top of aesni_core: layouts, block builders and kernel functions.

State words are named by their logical index k (S0..S15) at a block boundary
and by their physical slot p = (q + k) mod 16, where q is the number of
blocks processed since the last canonical (phase-0) boundary. A layout says
where each word lives at a boundary: a vector register or its 16-byte slot in
memory (the caller's state array or a stack frame). Each block applies

    T = A(S0 ^ S1) ^ M,  C = T ^ ROTL40(S9),  S0' = A(S13) ^ T,
    S3 ^= M,  S13 ^= M,  rotate,

with the injections kept as pending XOR terms until a register/memory
transition or a use needs the word (equal terms cancel, which removes most
of the injections of the initialization and the finalization).
"""

from aesni_core import Region, ConstPool, lower, RegionError

C0 = int.from_bytes(bytes.fromhex("3243f6a8885a308d313198a2e0370734"), "little")
C1 = int.from_bytes(bytes.fromhex("4a4093822299f31d0082efa98ec4e6c8"), "little")


def kind(k):
    return "W" if k >= 13 else ("Y" if k >= 3 else "E")


class Layout:
    """home(k, p, q) -> register number or None (memory slot p)."""

    def __init__(self, name, fn):
        self.name = name
        self.fn = fn

    def home(self, k, q):
        return self.fn(k, (q + k) % 16, q % 16)


class Policy:
    def __init__(self, y_eager=True, e_eager=True, x="use", load_once=False, aes_reuse=False,
                 spill_mat=True, fp_chain=False, wlag=0, split=0, pin_xt=False, pin_inputs=True):
        self.y_eager = y_eager      # materialize S13 ^= M when the word becomes S12
        self.e_eager = e_eager      # materialize S3 ^= M when the word becomes S2
        self.x = x                  # 'use', 'tern' or 'chain' (see make_x)
        self.load_once = load_once  # load multi-use memory operands into a register once
        self.aes_reuse = aes_reuse  # derive A(x) of an earlier AES input with XORs
        self.spill_mat = spill_mat  # apply pending terms before spilling a word
        self.fp_chain = fp_chain    # last XOR into the AES input as vxorps (Skylake-SP bypass)
        self.wlag = wlag            # decryption: emit S0' = A(S13) ^ K this many blocks later
        self.split = split          # first blocks: S0' = AESENC(S13, 0) ^ T (S13 ready early)
        self.pin_xt = pin_xt        # X, T (and the XOR tree of X) in the register of S0 (in place)
        self.pin_inputs = pin_inputs  # False: input-only words stay memory/constant operands


class StateRegion:
    def __init__(self, ks, name, q, state_reg, layout=None, policy=None):
        self.ks = ks
        self.R = Region(ks.model, ks.consts, name)
        self.lay = layout or ks.layout
        self.pol = policy or Policy()
        self.R.aes_reuse = self.pol.aes_reuse
        self.q = q % 16
        self.state_reg = state_reg
        self.slots = None
        self.memv = {}   # address -> current memory value
        self.outs = []
        self.avoid = set()
        self.nblk = 0

    def addr(self, p):
        return f"{16 * (p % 16)}(%{self.state_reg})"

    # ---- start ----
    def start_layout(self):
        self.slots = []
        for k in range(16):
            p = (self.q + k) % 16
            r = self.lay.home(k, self.q)
            if r is None:
                v = self.R.mem(self.addr(p), f"s{p}")
                self.memv[self.addr(p)] = v
            else:
                v = self.R.live(r, f"s{p}")
            self.slots.append([v, []])

    def start_canonical(self):
        assert self.q == 0
        self.slots = []
        for k in range(16):
            v = self.R.mem(self.addr(k), f"s{k}")
            self.memv[self.addr(k)] = v
            self.slots.append([v, []])

    def start_values(self, vals):
        self.slots = [[v, []] for v in vals]

    # ---- helpers ----
    def mat(self, k, home=None):
        s = self.slots[k]
        v = self.R.xor(s[0], *s[1]) if s[1] else s[0]
        if home is not None:
            v = self.R.pin(v, home)
        s[0], s[1] = v, []
        return v

    def _pin_tree(self, v, reg):
        """Computes v (and the private XOR nodes below it) in register reg."""
        if v.op in ("xor", "xor3") and v.home is None and v.cse_ok:
            for a in v.args:
                if a.op in ("xor", "xor3") and a.home is None and a.cse_ok and len(
                        [u for u in self.R.vals if a in u.args]) == 1:
                    self._pin_tree(a, reg)
        if v.home is None and v.op not in ("mem", "live", "zero"):
            v.home = reg
            v.cse_ok = False

    def _input_only(self, v):
        return v.op in ("mem", "zero") or (v.op in ("xor", "xor3") and not any(
            a in self.R.atom_vals for a in v.form[0]))

    def _reg_of(self, v):
        if v.op == "mem":
            return None
        return v.home

    def make_x(self):
        R, pol = self.R, self.pol
        s0, s1 = self.slots[0], self.slots[1]
        if pol.x == "tern3":
            # Q = S0 ^ S1 off the chain, then one vpternlogq with both pending plaintexts
            pends = s0[1] + s1[1]
            if len(pends) == 2:
                q = R.xor(s0[0], s1[0])
                return R._xor3(q, pends[0], pends[1])
            return R.xor(s0[0], s1[0], *pends, late=pends)
        if pol.x == "tern":
            # S0 ^ S1 with the pending injections last (one vpternlogq)
            pends = s0[1] + s1[1]
            return R.xor(s0[0], s1[0], *pends, late=pends)
        if pol.x == "chain":
            # X = (S0 ^ base1) ^ pending1 keeps one XOR between the newest
            # plaintext and the AES; S1 is materialized separately.
            e0 = self.mat(0, self.lay.home(0, self.q))
            if s1[1]:
                p = R.xor(e0, s1[0])
                x = R.xor(p, *s1[1])
                self.mat(1, self.lay.home(1, self.q))
                return x
            return R.xor(e0, s1[0])
        e0 = self.mat(0, self.lay.home(0, self.q))
        e1 = self.mat(1, self.lay.home(1, self.q))
        return R.xor(e0, e1)

    # ---- one block ----
    def block(self, mode, inp, out_addr=None, war=(), partial=None):
        """mode: absorb / enc / dec; inp: M (absorb, enc) or C (dec).
        partial (dec only): ('and', mask_val) or ('maskz',) to clear unused bytes.
        Returns the output value (C or M) or None."""
        R = self.R
        X = self.make_x()
        if self.pol.pin_xt:
            self._pin_tree(X, self.lay.home(0, self.q))
        if self.pol.fp_chain and X.op == "xor" and X.cse_ok:
            X.fpdom = True
        out = None
        if mode in ("absorb", "enc"):
            M = inp
            T = R.aes(X, M)
            if self.pol.pin_xt:
                self._pin_tree(T, self.lay.home(0, self.q))
            if self.nblk < self.pol.split:
                A13 = R.aes(self.slots[13][0], R.zero_mem())
                if self.pol.pin_xt and A13.home is None:
                    A13.home = self.lay.home(13, self.q)
                    A13.cse_ok = False
                W = R.xor(A13, T)
            else:
                W = R.aes(self.slots[13][0], T)
            if mode == "enc":
                tap = R.rot(self.mat(9))
                out = R.xor(T, tap)
        else:
            tap = R.rot(self.mat(9))
            K = R.xor(inp, tap)
            Mf = R.aes(X, K)
            if partial is None:
                M = Mf
                lag = self.pol.wlag
                R.cur_blk += lag
                W = R.aes(self.slots[13][0], K)
                R.cur_blk -= lag
            else:
                M = R.andm(Mf, partial[1]) if partial[0] == "and" else R.maskz(Mf)
                T = R.aes(X, M)
                W = R.aes(self.slots[13][0], T)
            out = M
        if out is not None and out_addr is not None:
            R.store(out, out_addr, war=war)
        self.slots[13][1].append(M)
        self.slots[3][1].append(M)
        self.slots = self.slots[1:] + [[W, []]]
        self.nblk += 1
        self.q = (self.q + 1) % 16
        R.cur_blk += 0.5
        self.boundary()
        R.cur_blk += 0.5
        return out

    def boundary(self):
        """Apply the layout's register/memory transitions at the current boundary."""
        R, pol, q = self.R, self.pol, self.q
        for k in range(16):
            s = self.slots[k]
            want = self.lay.home(k, q)
            base, pend = s
            cur = self._reg_of(base)
            mem_here = base.op == "mem"
            changed_kind = k in (12, 2)
            eager = (k == 12 and pol.y_eager) or (k == 2 and pol.e_eager)
            if want is not None:
                if not pol.pin_inputs and self._input_only(base) and not pend:
                    continue
                if cur != want:
                    if pend and eager:
                        self.mat(k, want)
                    else:
                        s[0] = R.pin(base, want)
                elif changed_kind and pend and eager:
                    self.mat(k, want)
            else:
                p = (q + k) % 16
                a = self.addr(p)
                if mem_here and base.addr == a:
                    continue
                if pend and (pol.spill_mat or eager):
                    v = self.mat(k)
                else:
                    v = base
                self._store_slot(k, v, a)

    def _store_slot(self, k, v, a):
        st = self.R.store(v, a, war=[self.memv[a]] if a in self.memv else [])
        nv = self.R.mem(a, f"spill", form=v.form, after=[st])
        self.memv[a] = nv
        self.slots[k][0] = nv

    # ---- end ----
    def finish_layout(self, q_new=None, lay=None):
        """Words at the positions of layout lay (default: the region's) at phase
        q_new (default: current phase)."""
        if q_new is not None:
            self.q = q_new % 16
        if lay is not None:
            self.lay = lay
        outs = []
        for k in range(16):
            want = self.lay.home(k, self.q)
            if want is not None:
                v = self.mat(k)
                if v.home is None and v.op not in ("mem", "live", "zero"):
                    v.home = want
                outs.append((v, want))
        for k in range(16):
            if self.lay.home(k, self.q) is None:
                a = self.addr(self.q + k)
                base, pend = self.slots[k]
                if base.op == "mem" and base.addr == a and not pend:
                    continue
                self._store_slot(k, self.mat(k), a)
        self.outs.extend(outs)

    def finish_canonical(self):
        """All words stored in logical order at state_reg (state array)."""
        for k in range(16):
            a = f"{16 * k}(%{self.state_reg})"
            base, pend = self.slots[k]
            if base.op == "mem" and base.addr == a and not pend:
                continue
            self._store_slot(k, self.mat(k), a)

    def lower(self, extra_outs=()):
        ks = self.ks
        outs = list(self.outs) + list(extra_outs)
        return lower(self.R, outs, ks.regs, ks.lowregs, ks.temps, load_once=self.pol.load_once,
                     avoid=self.avoid, window=getattr(self, "window", None) or ks.window,
                     reserve=ks.reserve,
                     temp_window=ks.temp_window,
                     order=getattr(self, "order", None) or getattr(ks, "order", "height"))


