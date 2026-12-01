#!/usr/bin/env python3
"""Generates the AArch64 HiAE kernel sets (src/asm/aarch64/hiae_arm_*.S).

usage: gen_arm.py [--outdir DIR]   (writes DIR/aarch64/hiae_arm_<uarch>.S;
                                     default DIR = src/asm)
"""
import argparse
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arm_hiae as H  # noqa: E402

CORES = [
    H.Core('arm-m4', 'arm_m4', eor3=True, inorder=False, group=2, pair_ldst=True,
           dec_variant='chain',
           doc='Apple M4: EOR3, four SIMD pipes'),
    H.Core('arm-v3', 'arm_v3', eor3=True, inorder=False, group=2, pair_ldst=True,
           fold_absorb=True,
           doc='Neoverse V3/V3AE: EOR3, two SIMD pipes, minimum vector op count'),
    H.Core('arm-a55', 'arm_a55', eor3=False, inorder=True, group=2,
           families='HIAE_KFAM_ARM | HIAE_KFAM_ARM_SHA3', features='0',
           doc='Cortex-A55: base ARMv8 AES only, statically scheduled for the in-order '
               'dual-issue pipeline, 64-bit loads'),
    H.Core('arm-sha3-generic', 'arm_sha3_generic', eor3=True, inorder=True, dloads=False,
           group=2, pair_ldst=True,
           doc='generic AArch64 with AES and SHA3 (EOR3): 128-bit loads and stores, '
               'statically scheduled for in-order dual issue, no core-specific tricks'),
    H.Core('arm-generic', 'arm_generic', eor3=False, inorder=True, dloads=False,
           group=2, pair_ldst=True,
           families='HIAE_KFAM_ARM | HIAE_KFAM_ARM_SHA3', features='0',
           doc='generic AArch64 with base ARMv8 AES only: as arm-sha3-generic without EOR3'),
]


def main():
    ap = argparse.ArgumentParser()
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument('--outdir', default=os.path.join(root, 'src', 'asm'))
    ap.add_argument('--only', default=None)
    a = ap.parse_args()
    d = os.path.join(a.outdir, 'aarch64')
    os.makedirs(d, exist_ok=True)
    for core in CORES:
        if a.only and core.name != a.only:
            continue
        name = 'hiae_' + core.ident + '.S'
        with open(os.path.join(d, name), 'w') as fh:
            fh.write(H.gen_file(core))


if __name__ == '__main__':
    main()
