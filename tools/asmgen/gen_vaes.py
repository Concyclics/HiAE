#!/usr/bin/env python3
"""Generate the VAES+AVX512 kernel sets src/asm/x86_64/hiae_vaes_<uarch>.S.

usage: gen_vaes.py [--outdir DIR]   (default: the repository's src/asm)
Each set is one configuration below: a latency/port model for the list
scheduler plus algorithm choices; see vaes_funcs.py, vaes_cform.py and
vaes_packed.py.
"""
import argparse
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vaes_funcs  # noqa: E402

CONFIGS = [
    # Zen 4: 512-bit ops are double-pumped and the packed loop loses; 128-bit
    # code everywhere. Ternlog sources other than the destination have
    # latency 2: the newest plaintext enters the decryption chain through
    # the ternlog destination.
    dict(id='vaes_znver4', file='hiae_vaes_znver4.S', model='tunedlike', dec_chain='tern_dst',
         unroll=4, desc='AMD Zen 4 (EPYC 9004, Ryzen 7000).'),
    # Zen 5: native 512-bit; packed encryption from the smallest length the
    # packed path takes (208 B: +9% at 256 B), 128-bit absorption (already
    # at the AES latency bound), 2-cycle integer latency.
    dict(id='vaes_znver5', file='hiae_vaes_znver5.S', model='tunedlike', pmodel='zen5',
         dec_chain='tern_dst', packed_enc=1, pmin_enc=208, pmin_fenc=1536,
         pk_idx='mov', pk_mvp='shuf',
         desc='AMD Zen 5 / Zen 5c (EPYC 9005, Ryzen 9000).'),
    # Ice Lake: two 512-bit ports (p0 with AES, p5 with shuffles), 2-cycle
    # AES<->ALU round trip, few load slots: packed encryption and (long)
    # absorption with the gather index in a register and M[3g+1..] from a
    # lane shift.
    dict(id='vaes_icelake_server', file='hiae_vaes_icelake_server.S', model='tunedlike', pmodel='icl', dec_chain='tern',
         packed_enc=1, packed_absorb=1, pmin_enc=1536, pmin_fenc=1536, pmin_abs=3072,
         pmin_fabs=3072, pk_idx='mov', pk_mvp='shuf',
         desc='Intel Ice Lake / Tiger Lake / Rocket Lake.'),
    # Sapphire Rapids eliminates the register move: decryption as on Zen.
    dict(id='vaes_sapphirerapids', file='hiae_vaes_sapphirerapids.S', model='tunedlike', pmodel='icl', dec_chain='tern_dst',
         packed_enc=1, packed_absorb=1, pmin_enc=1536, pmin_fenc=1536, pmin_abs=3072,
         pmin_fabs=3072, pk_idx='mov', pk_mvp='shuf',
         desc='Intel Sapphire Rapids / Emerald Rapids / Granite Rapids.'),
    # Unknown / future cores: packed encryption only for long messages and
    # packed absorption from 3 KiB (+18-25% MAC on Ice Lake / Sapphire
    # Rapids, neutral where 128-bit absorption is already at the AES latency
    # bound). Decryption puts the newest plaintext in the
    # ternlog destination behind a register move: best on Zen 4/5 and on
    # Sapphire Rapids (moves eliminated); the alternatives cost 2-7% there.
    dict(id='vaes_generic', file='hiae_vaes_generic.S', model='tunedlike', pmodel='zen5',
         dec_chain='tern_dst', packed_enc=1, pmin_enc=1024, pmin_fenc=1536,
         packed_absorb=1, pmin_abs=3072, pmin_fabs=3072,
         pk_idx='mov', pk_mvp='shuf',
         desc='Any VAES+AVX512 CPU (unknown or future cores): conservative schedule, '
              'no instruction that is slow on either vendor on a critical path.'),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--outdir', default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                     '..', '..', 'src', 'asm'))
    ap.add_argument('--only', default=None)
    ap.add_argument('--set', action='append', default=[],
                    help='experiments: ID:key=val,key=val overrides a configuration')
    args = ap.parse_args()
    for spec in args.set:
        sid, _, kv = spec.partition(':')
        for cfg in CONFIGS:
            if cfg['id'] == sid:
                for item in kv.split(','):
                    k, _, v = item.partition('=')
                    cfg[k] = int(v) if v.lstrip('-').isdigit() else v
    od = os.path.join(args.outdir, 'x86_64')
    os.makedirs(od, exist_ok=True)
    for cfg in CONFIGS:
        if args.only and cfg['id'] != args.only:
            continue
        text = vaes_funcs.generate(cfg)
        with open(os.path.join(od, cfg['file']), 'w', newline='\n') as f:
            f.write(text)


if __name__ == '__main__':
    main()
