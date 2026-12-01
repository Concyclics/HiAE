#!/usr/bin/env python3
"""Generate the TSR-only AVX-512VL bulk loops (no algorithm changes)."""
from pathlib import Path
from collections import defaultdict
import re
import sys


def _instruction(line, aes_latency=3, tern_latency=2):
    """Read/write sets for the vector-only loop body (including exact in-place
    memory aliases). Preserve RAW, WAR, WAW and load-before-store ordering.
    """
    op, args = line.split(' ', 1)
    # Commas inside addressing operands are not operand separators.
    args = re.split(r', (?!%%rax\))', args)
    if op == 'vpternlogq':
        args = args[1:]
    def resources(x):
        if '(' in x:
            offset = x.split('(')[0] or '0'
            return {'mem:' + offset}
        return set(re.findall(r'%%xmm\d+', x))
    writes = resources(args[-1])
    reads = set().union(*(resources(x) for x in args[:-1]))
    if op == 'vpternlogq':
        reads |= writes
    load = any('(' in x for x in args[:-1])
    latency = aes_latency if op == 'vaesenc' else tern_latency if op == 'vpternlogq' else 1
    if load:
        latency += 4
    return op, reads, writes, latency


def _schedule_encrypt(lines):
    """Reorder the 16-block vector body with explicit RAW/WAR/WAW dependencies.

    Equal input/output offsets are aliases, preserving exact in-place operation.
    The small Zen 4 latency model is a heuristic, not a timing guarantee.
    Entry/exit state and loop control are unchanged.
    """
    start = next(i for i, x in enumerate(lines) if x.startswith('prefetch'))
    while lines[start].startswith('prefetch'):
        start += 1
    end = lines.index('addq $256, %%rax')
    a, body, z = lines[:start], lines[start:end], lines[end:]
    ins = [_instruction(x) for x in body]
    deps = [dict() for _ in body]
    writer, readers = {}, defaultdict(set)
    for i, (_, rd, wr, _) in enumerate(ins):
        for r in rd:
            if r in writer:
                p = writer[r]
                deps[i][p] = ins[p][3]
        for r in wr:
            if r in writer:
                p = writer[r]
                deps[i][p] = max(deps[i].get(p, 0), 1)
            for p in readers[r]:
                if p != i:
                    deps[i][p] = max(deps[i].get(p, 0), 1)
        for r in wr:
            writer[r] = i
            readers[r].clear()
        for r in rd - wr:
            readers[r].add(i)
    succ = [dict() for _ in body]
    for j, ds in enumerate(deps):
        for i, latency in ds.items():
            succ[i][j] = latency
    critical = [0] * len(body)
    for i in range(len(body)-1, -1, -1):
        critical[i] = max((lat + critical[j] for j, lat in succ[i].items()), default=ins[i][3])
    remaining = set(range(len(body)))
    issued, ordered = {}, []
    cycle, slots, aes_slots = 0, 0, 0
    while remaining:
        ready = [i for i in remaining if all(p in issued and issued[p] + lat <= cycle for p, lat in deps[i].items())
                 and (ins[i][0] != 'vaesenc' or aes_slots < 2)]
        if not ready or slots >= 4:
            cycle += 1
            slots = aes_slots = 0
            continue
        i = max(ready, key=lambda j: (critical[j], -j))
        ordered.append(body[i]); remaining.remove(i); issued[i] = cycle; slots += 1
        if ins[i][0] == 'vaesenc':
            aes_slots += 1
    return a + ordered + z


def encrypt():
    lines = [f"vmovdqa64 {16*j}(%3), %%xmm{j}" for j in range(16)]
    lines += ["vmovdqu64 %4, %%xmm31", "xorq %%rax, %%rax", ".p2align 5", "1:",
              "cmpq %2, %%rax", "jge 2f",
              "prefetcht0 256(%1, %%rax)", "prefetcht0 320(%1, %%rax)",
              "prefetcht0 256(%0, %%rax)", "prefetcht0 320(%0, %%rax)"]
    for start in range(0, 16, 4):
        lines += [f"vmovdqu64 {16*i}(%1, %%rax), %%xmm{16+i%4}"
                  for i in range(start, start+4)]
        for i in range(start, start+4):
            def s(n):
                return f"%%xmm{(i+n)%16}"
            m = f"%%xmm{16+i%4}"
            t = f"%%xmm{20+i%4}"
            lines += [f"vpxorq {s(0)}, {s(1)}, {t}",
                      f"vaesenc {m}, {t}, {t}",
                      f"vaesenc {t}, {s(13)}, {s(0)}",
                      f"vpxorq {s(3)}, {m}, {s(3)}",
                      f"vpxorq {s(13)}, {m}, {s(13)}",
                      f"vpshufb %%xmm31, {s(9)}, %%xmm28",
                      f"vpxorq %%xmm28, {t}, {t}"]
        lines += [f"vmovdqu64 %%xmm{20+i%4}, {16*i}(%0, %%rax)"
                  for i in range(start, start+4)]
    lines += ["addq $256, %%rax", "jmp 1b", "2:"]
    lines += [f"vmovdqa64 %%xmm{j}, {16*j}(%3)" for j in range(16)]
    return _schedule_encrypt(lines)


def decrypt():
    lines = [f"vmovdqa64 {16*j}(%3), %%xmm{j}" for j in range(16)]
    lines += ["vmovdqu64 %4, %%xmm31"]
    lines += [f"vpxorq %%xmm{j}, %%xmm{j}, %%xmm{j}" for j in range(16, 20)]
    lines += ["vpxorq %%xmm0, %%xmm1, %%xmm29",
              "vpxorq %%xmm1, %%xmm2, %%xmm30",
              "xorq %%rax, %%rax", ".p2align 5", "1:",
              "cmpq %2, %%rax", "jge 2f",
              "prefetcht0 256(%1, %%rax)", "prefetcht0 320(%1, %%rax)",
              "prefetcht0 256(%0, %%rax)", "prefetcht0 320(%0, %%rax)"]
    for i in range(16):
        def s(n):
            return f"%%xmm{(i+n)%16}"
        m = f"%%xmm{16+i%4}"
        m2 = f"%%xmm{16+(i-2)%4}"
        m3 = f"%%xmm{16+(i-3)%4}"
        d = f"%%xmm{29+i%2}"
        t = f"%%xmm{20+i%4}"
        c = f"%%xmm{24+i%4}"
        lines += [f"vmovdqa64 {m2}, {t}",
                  f"vpternlogq $0x96, {m3}, {d}, {t}",
                  f"vpxorq {s(2)}, {s(3)}, {d}",
                  f"vpshufb %%xmm31, {s(9)}, {c}",
                  f"vpxorq {16*i}(%1, %%rax), {c}, {c}",
                  f"vaesenc {c}, {t}, {m}",
                  f"vaesenc {c}, {s(13)}, {s(0)}",
                  f"vpxorq {m}, {s(13)}, {s(13)}",
                  f"vmovdqu64 {m}, {16*i}(%0, %%rax)"]
    lines += ["addq $256, %%rax", "jmp 1b", "2:"]
    # After a multiple of 16 blocks, xmm17..19 are the last three plaintexts.
    lines += [f"vpxorq %%xmm{17+j}, %%xmm{j}, %%xmm{j}" for j in range(3)]
    lines += [f"vmovdqa64 %%xmm{j}, {16*j}(%3)" for j in range(16)]
    return lines


def render():
    description = """/* Generated by gen_tsr_asm.py; edit the generator, then regenerate.
 *
 * TSR, 16 blocks / 256 bytes per iteration. Operands:
 * %0 dst, %1 src, %2 nonzero prefix (multiple of 256), %3 state, %4 TAP_IDX.
 * Callers declare xmm0..31, rax, cc and memory clobbers.
 * Encryption keeps the true state and the byte-permutation mask in xmm31. Its
 * instructions are scheduled across the 16-block body with explicit register
 * dependencies and input/output memory aliases, preserving exact in-place use.
 *
 * Decryption: before block i, rotating stored state V differs from true state only
 * in S0 = V0 ^ M[i-3], S1 = V1 ^ M[i-2], S2 = V2 ^ M[i-1]. Negative-index
 * messages are zero at each call. The S3 injection is omitted in the loop;
 * S13 and the TSR tap P(S9) retain their exact original values.
 *
 * xmm29/30 alternate D[i] = V0 ^ V1. Prepare D[i+2] = V2 ^ V3 before the
 * state rotates; vpternlogq combines D[i], M[i-3], M[i-2] for the AES input.
 * Keep M[i-2] in the ternlog destination: operand order matters on Zen 4.
 * xmm16..19 hold the last four plaintexts, xmm20..23 the reconstructed AES
 * inputs, xmm24..27 the unmasked ciphertexts, xmm31 the byte-permutation mask.
 * Restore the three omitted injections before writing state back, including
 * before the caller handles a tail. Ciphertext, tags, in-place operation and
 * repeated stream calls therefore use the original TSR semantics.
 */
#ifndef HIAE_TSR_ASM_H
#define HIAE_TSR_ASM_H

"""
    def emit(name, lines):
        lines = list(lines)
        if "--no-prefetch" in sys.argv:
            lines = [x for x in lines if not x.startswith("prefetcht0 ")]
        if "--alignr" in sys.argv:
            lines = [re.sub(r"^vpshufb %%xmm31, (%%xmm\d+), (%%xmm\d+)$",
                            r"vpalignr $11, \1, \1, \2", x) for x in lines
                     if x != "vmovdqu64 %4, %%xmm31"]
        return "#define " + name + r" \\"[:-1] + "\n" + (r" \\"[:-1] + "\n").join(f'  "{line};"' for line in lines)
    body = emit("HIAE_TSR_ENC_ASM", encrypt()) + "\n\n" + emit("HIAE_TSR_DEC_ASM", decrypt())

    return description + body + "\n\n#endif\n"


if __name__ == "__main__":
    # usage: gen_tsr_asm.py [OUT]; without OUT, writes src/hiae/asm/hiae_tsr_asm.h in this repository
    if len(sys.argv) > 1 and sys.argv[1].startswith("-"):
        print("usage: gen_tsr_asm.py [OUT]")
        sys.exit(0)
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
    else:
        root = Path(__file__).resolve().parents[1]
        target = root / "src" / "hiae" / "asm" / "hiae_tsr_asm.h"
    target.write_text(render(), encoding="utf-8", newline="\n")
