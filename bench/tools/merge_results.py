#!/usr/bin/env python3
"""Merge benchmark detail CSVs of several platforms into CSV tables.

usage: merge_results.py -o OUTDIR [--uarch LABEL=NAME ...] LABEL=DETAIL_CSV [LABEL=DETAIL_CSV ...]

Writes into OUTDIR:
  results_long.csv   one row per platform, algorithm, mode and length: median / min / max Gbit/s
                     over the rounds, spread, median cycles/byte (estimated clock), code path,
                     compiler and flags
  results_wide.csv   one row per platform, mode and length: median Gbit/s of every algorithm,
                     the fastest other algorithm and the ratio HiAE / fastest other
  mode_<mode>.csv    the same as results_wide.csv for one mode
Medians are recomputed from the individual rounds of each detail CSV. CyclesPerByte uses the
clock estimate recorded in the CSV, or --ghz LABEL=GHZ when given; it is left empty when the
recorded estimate exceeds 6.5 GHz without an override (earlier bench versions over-estimated the
clock on Golden Cove and later Intel cores, which fold immediate-add chains, and on Apple cores,
whose assembler read the ';' separators as comments).
"""
import argparse
import csv
import os
import statistics
from collections import defaultdict

MODES = ["Encryption Only", "Decryption Only", "AEAD", "AEAD Decrypt", "AD Only"]
MODE_FILE = {"Encryption Only": "encrypt", "Decryption Only": "decrypt", "AEAD": "aead_encrypt",
             "AEAD Decrypt": "aead_decrypt", "AD Only": "ad_only"}
# Column per algorithm; stream modes use the unauthenticated names of the same algorithm.
COLUMNS = ["HiAE", "AEGIS-128L", "AEGIS-256", "Rocca", "Rocca-S", "AES-256-GCM", "SNOW-V-GCM"]
STREAM_NAME = {"AES-256-GCM": "AES-256-CTR", "SNOW-V-GCM": "SNOW-V"}
STREAM_MODES = {"Encryption Only", "Decryption Only"}


def column_of(cipher):
    for k, v in STREAM_NAME.items():
        if cipher == v:
            return k
    return cipher


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--outdir", required=True)
    ap.add_argument("--uarch", action="append", default=[], metavar="LABEL=NAME")
    ap.add_argument("--ghz", action="append", default=[], metavar="LABEL=GHZ",
                    help="core clock for cycles/byte instead of the recorded estimate")
    ap.add_argument("runs", nargs="+", metavar="LABEL=DETAIL_CSV")
    a = ap.parse_args()
    uarch = dict(x.split("=", 1) for x in a.uarch)
    ghz = {k: float(v) for k, v in (x.split("=", 1) for x in a.ghz)}
    os.makedirs(a.outdir, exist_ok=True)

    long_rows, wide = [], defaultdict(dict)  # wide[(platform, mode, length)][column] = median
    meta = {}
    for spec in a.runs:
        label, path = spec.split("=", 1)
        rounds = defaultdict(list)
        cpb = defaultdict(list)
        info = {}
        with open(path, newline="", encoding="utf-8-sig") as fd:
            for r in csv.DictReader(fd):
                key = (r["Cipher"], r["Mode"], int(r["Length"]))
                rounds[key].append(float(r["Gbps"]))
                if label in ghz:
                    cpb[key].append(ghz[label] * 1e9 / (float(r["Gbps"]) * 1.25e8))
                elif r.get("CyclesPerByte") and float(r.get("CoreGHz") or 0) <= 6.5:
                    cpb[key].append(float(r["CyclesPerByte"]))
                info.setdefault(r["Cipher"], r)
        meta[label] = next(iter(info.values()))
        for (cipher, mode, n), vals in sorted(rounds.items(), key=lambda kv: (MODES.index(kv[0][1]), kv[0][2], kv[0][0])):
            r = info[cipher]
            med = statistics.median(vals)
            long_rows.append({
                "Platform": label, "Microarchitecture": uarch.get(label, ""), "CPU": r["CPU"],
                "Cipher": cipher, "Mode": mode, "Length": n,
                "MedianGbps": f"{med:.2f}", "MinGbps": f"{min(vals):.2f}", "MaxGbps": f"{max(vals):.2f}",
                "Rounds": len(vals), "SpreadPct": f"{100 * (max(vals) / min(vals) - 1):.1f}",
                "CyclesPerByte": f"{statistics.median(cpb[(cipher, mode, n)]):.3f}" if cpb[(cipher, mode, n)] else "",
                "CodePath": r["CodePath"], "Compiler": r["Compiler"], "Flags": r["Flags"],
                "ADBytes": r["ADBytes"], "NonceBytes": r["NonceBytes"], "TagBytes": r["TagBytes"],
                "TargetMs": r["TargetMs"], "Protocol": r["Protocol"], "Profile": r["Profile"]})
            wide[(label, mode, n)][column_of(cipher)] = med

    with open(os.path.join(a.outdir, "results_long.csv"), "w", newline="", encoding="utf-8") as fd:
        w = csv.DictWriter(fd, fieldnames=list(long_rows[0]))
        w.writeheader()
        w.writerows(long_rows)

    present = [c for c in COLUMNS if any(c in v for v in wide.values())]
    header = ["Platform", "Microarchitecture", "CPU", "Mode", "Length"] + present + \
             ["BestOther", "HiAE/BestOther"]
    rows_by_mode = defaultdict(list)
    for (label, mode, n), vals in wide.items():
        others = {c: v for c, v in vals.items() if c != "HiAE"}
        best = max(others, key=others.get) if others else ""
        if best and mode in STREAM_MODES:
            best_name = STREAM_NAME.get(best, best)
        else:
            best_name = best
        row = {"Platform": label, "Microarchitecture": uarch.get(label, ""), "CPU": meta[label]["CPU"],
               "Mode": mode, "Length": n}
        for c in present:
            row[c] = f"{vals[c]:.2f}" if c in vals else ""
        row["BestOther"] = best_name
        row["HiAE/BestOther"] = f"{vals['HiAE'] / others[best]:.3f}" if best and "HiAE" in vals else ""
        rows_by_mode[mode].append(row)
    order = [x.split("=", 1)[0] for x in a.runs]
    all_rows = []
    for mode in MODES:
        rows = sorted(rows_by_mode.get(mode, []), key=lambda r: (order.index(r["Platform"]), r["Length"]))
        if not rows:
            continue
        all_rows += rows
        with open(os.path.join(a.outdir, f"mode_{MODE_FILE[mode]}.csv"), "w", newline="", encoding="utf-8") as fd:
            w = csv.DictWriter(fd, fieldnames=header)
            w.writeheader()
            w.writerows(rows)
    with open(os.path.join(a.outdir, "results_wide.csv"), "w", newline="", encoding="utf-8") as fd:
        w = csv.DictWriter(fd, fieldnames=header)
        w.writeheader()
        w.writerows(all_rows)
    print(f"{len(long_rows)} measurements from {len(a.runs)} platform(s) -> {a.outdir}")


if __name__ == "__main__":
    main()
