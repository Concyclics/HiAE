#!/usr/bin/env python3
"""Generate the AES-NI (AVX encoding, 16 vector registers) bulk decryption loops of HiAE, HiAE-LAZY,
TSR and TSR'.

Decryption is latency-bound.  Two loops through M_i set its speed:
  * M_i enters S3, which is S1 two steps later: the AES input of step i+2.  The loops form that
    input at step i as (S2 ^ S3) ^ M_i, so the loop is aes -> xor -> aes;
  * M_i enters S13, which is S9 four steps later: the round key of step i+4.  HiAE-LAZY and TSR'
    defer this injection until the word is S9 and add M_{i-4} to the round key with a last XOR
    (for TSR' the tap is then SR of the word without M_{i-4}).  TSR applies SR to S9 after the
    injection, so its loop keeps the shuffle.
With only 16 vector registers the 16 state words cannot all stay in registers.  The loops keep
S2, the two pending AES inputs, S9..S15 and, with the deferred injection, M_{i-4}..M_{i-1}.  S9 goes
to the state array after the round key is formed and comes back six steps later as S3, so S3..S8
are only in memory.  The words move between registers as the state rotates; the generator assigns
them for one 16-block iteration and adds register moves at its end to restore the assignment of
the loop head.  Each step issues the AES that gives M_i before the one that gives the new word.
"""
from pathlib import Path
import sys

# name: (byte-permutation tap, S13 injection deferred to S9)
CIPHERS = {"HIAE": (False, False), "LAZY": (False, True), "TSR": (True, False), "TSRP": (True, True)}


class Registers:
    """Which xmm register holds which value; new values take the register freed longest ago."""

    def __init__(self):
        self.free = [f"%%xmm{j}" for j in range(16)]
        self.where = {}

    def new(self, v):
        r = self.free.pop(0)
        self.where[v] = r
        return r

    def __getitem__(self, v):
        return self.where[v]

    def kill(self, v):
        self.free.append(self.where.pop(v))

    def rename(self, old, new):
        self.where[new] = self.where.pop(old)

    def rotate(self):
        """Step i+1: S_k becomes S_{k-1}, the new word W becomes S15."""
        self.where = {("S", 15) if v == "W" else ("S", v[1] - 1) if v[0] == "S" else v: r
                      for v, r in self.where.items()}


def restore(start, cur):
    """Register moves that bring the values of cur back to their registers in start."""
    moves = []
    pending = {start[v]: cur[v] for v in start if start[v] != cur[v]}  # destination <- source
    tmp = next(f"%%xmm{j}" for j in range(16) if f"%%xmm{j}" not in start.values())
    while pending:
        sources = set(pending.values())
        ready = [d for d in pending if d not in sources]
        if ready:
            moves.append(f"vmovdqa {pending.pop(ready[0])}, {ready[0]}")
            continue
        _, src = next(iter(pending.items()))  # only cycles are left, among loop-head registers
        moves.append(f"vmovdqa {src}, {tmp}")
        pending = {d: (tmp if s == src else s) for d, s in pending.items()}
    return moves


def decrypt(cipher):
    sr, defer = CIPHERS[cipher]
    lines = []
    e = lines.append
    reg = Registers()

    def home(k, i):  # S_k of step i in the state array
        return f"{16 * ((k + i) % 16)}(%3)"

    if sr:
        mask = reg.new("mask")
        e(f"vmovdqu %4, {mask}")
    # ("x", i): S0 ^ S1 of step i
    e(f"vmovdqa {home(2, 0)}, {reg.new(('S', 2))}")
    x0, x1 = reg.new(("x", 0)), reg.new(("x", 1))
    e(f"vmovdqa {home(0, 0)}, {x0}")
    e(f"vpxor {home(1, 0)}, {x0}, {x0}")
    e(f"vpxor {home(1, 0)}, {reg[('S', 2)]}, {x1}")
    for k in range(9, 16):
        e(f"vmovdqa {home(k, 0)}, {reg.new(('S', k))}")
    if defer:  # M_{-4}..M_{-1}: hist for TSR' (zero at the start of a message), zero for HiAE-LAZY
        for j in range(4):
            m = reg.new(("M", 12 + j))
            e(f"vmovdqu {16 * j}(%5), {m}" if cipher == "TSRP" else f"vpxor {m}, {m}, {m}")
    start = dict(reg.where)
    lines += ["xorq %%rax, %%rax", ".p2align 5", "1:", "cmpq %2, %%rax", "jge 2f",
              "prefetcht0 256(%1, %%rax)", "prefetcht0 320(%1, %%rax)",
              "prefetcht0 256(%0, %%rax)", "prefetcht0 320(%0, %%rax)"]
    for i in range(16):
        c, d = f"{16 * i}(%1, %%rax)", f"{16 * i}(%0, %%rax)"
        s9 = reg[("S", 9)]
        # t: the ciphertext without the keystream tap, the round key of both AES of this step
        if defer:  # S9 omits M_{i-4}
            w = reg.new("W")
            m4 = reg[("M", (i - 4) % 16)]
            e(f"vpshufb {mask}, {s9}, {w}" if sr else f"vpxor {c}, {s9}, {w}")
            e(f"vpxor {m4}, {s9}, {s9}")
            e(f"vmovdqa {s9}, {home(9, i)}")
            if sr:
                e(f"vpxor {c}, {w}, {s9}")
                e(f"vpxor {m4}, {s9}, {s9}")
            else:
                e(f"vpxor {m4}, {w}, {s9}")
            m = m4  # M_i replaces M_{i-4}
        else:
            e(f"vmovdqa {s9}, {home(9, i)}")
            if sr:
                e(f"vpshufb {mask}, {s9}, {s9}")
            e(f"vpxor {c}, {s9}, {s9}")
            w = reg.new("W")
            m = reg.new("Mi")
        reg.rename(("S", 9), "t")
        # M_i = AESL(S0 ^ S1) ^ t; the AES input of step i+2; the S3 injection
        s2, x = reg[("S", 2)], reg[("x", i)]
        if i >= 14:  # S2 of the last two steps is S0, S1 after the loop
            e(f"vmovdqa {s2}, {home(2, i)}")
        e(f"vpxor {home(3, i)}, {s2}, {s2}")
        e(f"vaesenc {s9}, {x}, {m}")
        e(f"vaesenc {s9}, {reg[('S', 13)]}, {w}")
        e(f"vpxor {m}, {s2}, {s2}")
        reg.rename(("S", 2), ("x", (i + 2) % 16))
        e(f"vpxor {home(3, i)}, {m}, {x}")
        reg.rename(("x", i), ("S", 3))
        if not defer:
            e(f"vpxor {m}, {reg[('S', 13)]}, {reg[('S', 13)]}")
        reg.kill("t")
        e(f"vmovdqu {m}, {d}")
        if defer:
            reg.rename(("M", (i - 4) % 16), ("M", i))
        else:
            reg.kill("Mi")
        reg.rotate()
    assert set(reg.where) == set(start)
    lines += restore(start, reg.where)
    lines += ["addq $256, %%rax", "jmp 1b", "2:"]
    if defer:  # add M_{i-4}..M_{i-1} back to S9..S12; TSR' leaves the last four plaintexts in hist
        for j in range(4):
            s, m = start[("S", 9 + j)], start[("M", 12 + j)]
            e(f"vpxor {m}, {s}, {s}")
            if cipher == "TSRP":
                e(f"vmovdqu {m}, {16 * j}(%5)")
    for v, r in start.items():
        if v[0] == "S":
            e(f"vmovdqa {r}, {home(v[1], 0)}")
    return lines


def render():
    description = """/* Generated by gen_aesni_dec_asm.py; edit the generator, then regenerate.
 *
 * AES-NI bulk decryption with AVX encoding and 16 vector registers, 16 blocks / 256 bytes per
 * iteration.  Operands: %0 dst, %1 src, %2 nonzero prefix (multiple of 256), %3 state,
 * %4 TAP_IDX (TSR, TSR'), %5 hist (TSR': M_{-4}..M_{-1} on entry, the last four plaintexts on exit).
 * Callers declare xmm0..15, rax, cc and memory clobbers.
 *
 * The AES input of step i+2 is formed at step i as (S2 ^ S3) ^ M_i.  HiAE-LAZY and TSR' defer the
 * S13 injection until the word is S9 and add M_{i-4} to the round key last.  Registers hold S2, the
 * two pending AES inputs, S9..S15 and, with the deferred injection, M_{i-4}..M_{i-1}; S9 goes to the
 * state array after the round key is formed and comes back six steps later as S3.  The state array
 * is exact on exit.
 */
#ifndef HIAE_AESNI_DEC_ASM_H
#define HIAE_AESNI_DEC_ASM_H

"""
    body = ""
    for cipher in CIPHERS:
        body += f"#define HIAE_AESNI_DEC_{cipher} \\\n" + " \\\n".join(f'  "{l};"' for l in decrypt(cipher))
        body += "\n\n"
    return description + body + "#endif\n"


if __name__ == "__main__":
    # usage: gen_aesni_dec_asm.py [OUT]; without OUT, writes src/hiae/asm/hiae_aesni_dec_asm.h in this repository
    if len(sys.argv) > 1 and sys.argv[1].startswith("-"):
        print("usage: gen_aesni_dec_asm.py [OUT]")
        sys.exit(0)
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
    else:
        root = Path(__file__).resolve().parents[1]
        target = root / "src" / "hiae" / "asm" / "hiae_aesni_dec_asm.h"
    target.write_text(render(), encoding="utf-8", newline="\n")
