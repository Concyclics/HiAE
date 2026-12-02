"""Validate and collect complete HiAE paper-run detail CSVs.

Accepts the current protocol (HiAE with its assembly kernels, Rocca added, four modes: encryption
only, decryption only, AEAD seal and open; lengths 64 B to 64 KiB) and the earlier three-mode
protocol (no Rocca, no decryption only, lengths 16 B to 64 KiB)."""
import argparse
import csv
import itertools
import math
import statistics
from pathlib import Path

MODES = {"AEAD", "AEAD Decrypt"}
OLD = dict(ciphers={"HiAE", "AES-256-GCM", "AEGIS-256", "AEGIS-128L", "Rocca-S"},
           stream_modes=("Encryption Only",),
           lengths={16, 64, 256, 512, 1024, 2048, 4096, 8192, 16384, 65536})
NEW = dict(ciphers={"HiAE", "AES-256-GCM", "AEGIS-256", "AEGIS-128L", "Rocca", "Rocca-S"},
           stream_modes=("Encryption Only", "Decryption Only"),
           lengths={64, 256, 1024, 4096, 8192, 16384, 65536})
PROTOCOLS = {
    "HiAE-rotl40-kernels-four-modes": NEW,
    "HiAE-rotl40-kernels-snowv": NEW,
    "HiAE-rotl40-opt1-three-modes": OLD,
    "HiAE-rotl40-opt1-snowv": OLD,
}

def collect(path, label, snowv=False):
    with path.open(newline="", encoding="utf-8-sig") as fd:
        first = next(csv.DictReader(fd), None)
    protocol = first["Protocol"] if first else ""
    if protocol not in PROTOCOLS or snowv != protocol.endswith("snowv"):
        raise ValueError(f"unknown protocol {protocol!r} (use --snowv for SNOW-V runs)")
    spec = PROTOCOLS[protocol]
    stream_modes, lengths = spec["stream_modes"], spec["lengths"]
    ciphers = spec["ciphers"] | {"SNOW-V-GCM"} if snowv else spec["ciphers"]
    expected_cases = set(itertools.product(ciphers, MODES, lengths))
    stream_ciphers = (ciphers - {"AES-256-GCM", "SNOW-V-GCM"}) | {"AES-256-CTR"}
    if snowv:
        stream_ciphers.add("SNOW-V")
    expected_cases.update(itertools.product(stream_ciphers, stream_modes, lengths))
    groups = {}
    with path.open(newline="", encoding="utf-8-sig") as fd:
        for r in csv.DictReader(fd):
            if r["Profile"] != "paper" or r["Protocol"] != protocol:
                raise ValueError("not a full paper run of this benchmark")
            stream = r["Mode"] in stream_modes
            if not stream and r["Mode"] not in MODES:
                continue
            if stream and (r["TagBytes"] != "0" or
                           (r["Cipher"] == "AES-256-CTR" and r["NonceBytes"] != "16")):
                raise ValueError("wrong encryption-only workload")
            if r["ADBytes"] != ("0" if stream else "48") or float(r["TargetMs"]) < 50:
                raise ValueError("wrong workload")
            key = (r["Cipher"], r["Mode"], int(r["Length"]))
            groups.setdefault(key, []).append(r)
    if groups.keys() != expected_cases:
        raise ValueError("paper matrix incomplete or contains unexpected algorithms")
    count = None
    for (cipher, mode, n), rows in sorted(groups.items()):
        rounds = sorted(int(r["Round"]) for r in rows)
        if not 5 <= len(rows) <= 64 or rounds != list(range(1, len(rows)+1)):
            raise ValueError("missing, duplicate or too few rounds")
        count = len(rows) if count is None else count
        if count != len(rows):
            raise ValueError("different round counts within one file")
        vals = [float(r["Gbps"]) for r in rows]
        if any(not math.isfinite(v) or v <= 0 for v in vals):
            raise ValueError("invalid throughput")
        a = rows[0]
        keys = ("CPU", "CodePath", "Compiler", "Flags", "ADBytes", "NonceBytes", "TagBytes", "TargetMs")
        if any(any(r[k] != a[k] for k in keys) for r in rows):
            raise ValueError("inconsistent metadata")
        yield dict(Platform=label, Protocol=protocol, Cipher=cipher, Mode=mode, Length=n,
                   MedianGbps=f"{statistics.median(vals):.4f}", Rounds=count,
                   SpreadPct=f"{100*(max(vals)/min(vals)-1):.1f}",
                   **{k: a[k] for k in keys})

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--snowv", action="store_true", help="collect runs built with SNOW-V (SNOWV=1)")
    p.add_argument("-o", "--output", type=Path, required=True)
    p.add_argument("runs", nargs="+", metavar="PLATFORM=DETAIL_CSV")
    a = p.parse_args()
    all_rows, labels = [], set()
    for spec in a.runs:
        label, sep, inp = spec.partition("=")
        if not label.strip() or not sep or not inp or label in labels:
            p.error("supply a unique platform label as PLATFORM=DETAIL_CSV")
        if a.output.resolve() == Path(inp).resolve():
            p.error("output must not overwrite an input")
        labels.add(label)
        try:
            all_rows.extend(collect(Path(inp), label, a.snowv))
        except (OSError, KeyError, ValueError) as e:
            p.error(f"{inp}: {e}")
    with a.output.open("w", newline="", encoding="utf-8") as fd:
        writer = csv.DictWriter(fd, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)

if __name__ == "__main__":
    main()
