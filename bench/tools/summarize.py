#!/usr/bin/env python3
"""Markdown summary of one or more benchmark detail CSVs (bench/results/*_detail.csv).

usage: summarize.py [-o OUT.md] DETAIL_CSV [DETAIL_CSV ...]

For every CSV (one platform) and mode: median Gbit/s per length and algorithm, the ratio of HiAE
to the fastest other algorithm, and the max/min round spread. Medians are recomputed from the
individual rounds.
"""
import argparse
import csv
import statistics
import sys
from collections import defaultdict

MODE_ORDER = ["Encryption Only", "Decryption Only", "AEAD", "AEAD Decrypt", "AD Only"]
MODE_TITLE = {
    "Encryption Only": "Encryption only (init + encryption, no AD, no tag)",
    "Decryption Only": "Decryption only (init + decryption, no AD, no tag check)",
    "AEAD": "AEAD encryption (seal, 48 B AD, tag)",
    "AEAD Decrypt": "AEAD decryption (open, 48 B AD, tag verified)",
    "AD Only": "AD only (empty message)",
}
CIPHER_ORDER = ["HiAE", "AEGIS-128L", "AEGIS-256", "Rocca", "Rocca-S", "AES-256-GCM", "AES-256-CTR",
                "SNOW-V-GCM", "SNOW-V"]


def load(path):
    rounds = defaultdict(list)
    meta = {}
    with open(path, newline="", encoding="utf-8-sig") as fd:
        for r in csv.DictReader(fd):
            rounds[(r["Mode"], r["Cipher"], int(r["Length"]))].append(float(r["Gbps"]))
            meta.setdefault("CPU", r["CPU"])
            meta.setdefault("Compiler", r["Compiler"])
            meta.setdefault("Flags", r["Flags"])
            meta.setdefault("Profile", r["Profile"])
            meta.setdefault("Protocol", r["Protocol"])
            meta.setdefault("TargetMs", r["TargetMs"])
            meta.setdefault("rounds", 0)
            meta["rounds"] = max(meta["rounds"], int(r["Round"]))
            if r["Cipher"] == "HiAE":
                meta.setdefault("HiAE", r["CodePath"])
            meta.setdefault("ghz", r["CoreGHz"])
    return rounds, meta


def order(names):
    return sorted(names, key=lambda c: (CIPHER_ORDER.index(c) if c in CIPHER_ORDER else 99, c))


def report(path, out):
    rounds, meta = load(path)
    out.write(f"## {meta.get('CPU', path)}\n\n")
    out.write(f"HiAE code path `{meta.get('HiAE', '?')}`; {meta.get('Compiler', '')}; flags `{meta.get('Flags', '')}`; "
              f"{meta['rounds']} rounds x {meta.get('TargetMs')} ms ({meta.get('Profile')}, {meta.get('Protocol')}); "
              f"estimated core clock {meta.get('ghz')} GHz. Source: `{path}`.\n\n")
    modes = [m for m in MODE_ORDER if any(k[0] == m for k in rounds)]
    for m in modes:
        ciphers = order({k[1] for k in rounds if k[0] == m})
        lengths = sorted({k[2] for k in rounds if k[0] == m})
        others = [c for c in ciphers if c != "HiAE"]
        out.write(f"### {MODE_TITLE.get(m, m)}\n\nMedian Gbit/s.\n\n")
        head = "| Bytes | " + " | ".join(ciphers)
        if "HiAE" in ciphers and others:
            head += " | HiAE / best other"
        out.write(head + " |\n|" + "---:|" * (len(ciphers) + 1 + ("HiAE" in ciphers and bool(others))) + "\n")
        worst_spread = 0.0
        for n in lengths:
            med = {}
            for c in ciphers:
                v = rounds.get((m, c, n))
                if v:
                    med[c] = statistics.median(v)
                    worst_spread = max(worst_spread, 100 * (max(v) / min(v) - 1))
            row = f"| {n} | " + " | ".join(f"{med[c]:.2f}" if c in med else "-" for c in ciphers)
            if "HiAE" in med and others:
                best = max((c for c in others if c in med), key=lambda c: med[c], default=None)
                row += f" | {med['HiAE'] / med[best]:.2f}x ({best})" if best else " | -"
            out.write(row + " |\n")
        out.write(f"\nLargest round-to-round spread in this mode: {worst_spread:.1f}%.\n\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", default=None)
    ap.add_argument("details", nargs="+")
    a = ap.parse_args()
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    out.write("# HiAE benchmark summary\n\n")
    for p in a.details:
        report(p, out)
    if a.output:
        out.close()


if __name__ == "__main__":
    main()
