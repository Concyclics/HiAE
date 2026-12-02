#!/usr/bin/env bash
# Benchmark HiAE and every baseline on this machine in four modes:
#   encryption only, decryption only, AEAD encryption (seal), AEAD decryption (open)
# Baselines: AEGIS-128L, AEGIS-256 (libaegis), Rocca (ToSC 2021), Rocca-S (reference code),
# AES-256-GCM / AES-256-CTR (OpenSSL), and SNOW-V-GCM / SNOW-V (Intel IPSec MB on x86-64 when
# installed, otherwise the built-in SIMD reference baselines/snowv, e.g. on ARM64).
# Lengths: 64, 256, 1024, 4096, 8192, 16384, 65536 bytes.
#
# Steps: build bench/ (with SNOW-V if available), self tests (known answers, 1501-message round
# trips), pick an idle core, interleaved timing of all algorithms, CSV + Markdown summary.
#
# usage: bench/run_all.sh [options]
#   --quick          4 lengths (64 B, 1, 16, 64 KiB), 3 rounds of 20 ms (smoke test, not for reporting)
#   --rounds N       interleaved rounds (default 5; paper runs need >= 5)
#   --time-ms T      target time per case and round (default 50; paper runs need >= 50)
#   --extended       also measure AD only (empty message)
#   --cpu N          pin to logical CPU N (Linux; default: least busy physical core)
#   --no-pin         do not pin
#   --snowv MODE     SNOW-V / SNOW-V-GCM implementation: auto (default; = on): Intel IPSec MB if it
#                    compiles and links on x86-64, else the built-in reference; ipsec: require IPSec MB;
#                    ref: built-in reference (ARM64 NEON AES + PMULL / x86-64 AES-NI + PCLMULQDQ); off
#   --impl NAME      force a HiAE backend (e.g. AES-NI on a VAES machine)
#   --kernel NAME    force a HiAE kernel set (e.g. vaes-znver4) or "intrin"
#   --only LIST      time only these algorithms (e.g. SNOW-V-GCM) to supplement an earlier run
#   --march M        build flavor (MARCH=M, default native)
#   --cc CC          compiler (default cc)
#   --tag TAG        output name prefix (default: <host>_<date>[_quick])
#   --out-dir DIR    output directory (default bench/results)
# Environment: SNOWV_CFLAGS / SNOWV_LIBS for a private IPSec MB install, OPENSSL=... as in bench/Makefile.
#
# Outputs in DIR: TAG.log (console), TAG_speed.csv (medians), TAG_detail.csv (every round, code
# paths, compiler, flags), TAG_summary.md (tables per mode with HiAE / best other).
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
rounds=5 time_ms=50 quick=0 extended=0 cpu=auto snowv=auto impl="" kernel="" march="" cc="" tag="" only=""
out_dir="$here/results"
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) quick=1 ;;
    --rounds) rounds=$2; shift ;;
    --time-ms) time_ms=$2; shift ;;
    --extended) extended=1 ;;
    --cpu) cpu=$2; shift ;;
    --no-pin) cpu=none ;;
    --snowv) snowv=$2; shift ;;
    --impl) impl=$2; shift ;;
    --kernel) kernel=$2; shift ;;
    --only) only=$2; shift ;;
    --march) march=$2; shift ;;
    --cc) cc=$2; shift ;;
    --tag) tag=$2; shift ;;
    --out-dir) out_dir=$2; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done
if [ "$quick" = 1 ]; then
  [ "$rounds" = 5 ] && rounds=3
  [ "$time_ms" = 50 ] && time_ms=20
fi

make_args=()
[ -n "$cc" ] && make_args+=("CC=$cc")
[ -n "$march" ] && make_args+=("MARCH=$march")
cc_cmd=${cc:-cc}

# ---- SNOW-V (Intel IPSec MB) ---------------------------------------------------------------
case "$snowv" in
  auto|on)
    snowv=ref
    case "$(uname -m)" in
      x86_64|amd64)
        probe=$(mktemp "${TMPDIR:-/tmp}/hiae_snowv_probe.XXXXXX")
        if printf '%s\n' '#include <intel-ipsec-mb.h>' 'int main(void){IMB_MGR *m = alloc_mb_mgr(0); return m == 0;}' |
             $cc_cmd ${SNOWV_CFLAGS:-} -x c - -o "$probe" ${SNOWV_LIBS:--lIPSec_MB} >/dev/null 2>&1; then
          snowv=ipsec
        else
          echo "== Intel IPSec MB not found: SNOW-V uses the built-in reference (baselines/snowv)"
        fi
        rm -f "$probe" ;;
    esac ;;
  ipsec|ref|off) ;;
  *) echo "--snowv must be auto, on, ipsec, ref or off" >&2; exit 2 ;;
esac
[ "$snowv" = ipsec ] && make_args+=("SNOWV=1")
[ "$snowv" = ref ] && make_args+=("SNOWV=ref")

# ---- build and self tests --------------------------------------------------------------------
echo "== build (${make_args[*]+${make_args[*]}})"
make -C "$here" ${make_args[@]+"${make_args[@]}"} all >/dev/null
bin="$here/$(make -s -C "$here" ${make_args[@]+"${make_args[@]}"} print-bin)"
run_args=(--rounds "$rounds" --time-ms "$time_ms")
[ "$quick" = 1 ] && run_args+=(--quick)
[ "$extended" = 1 ] && run_args+=(--extended)
[ -n "$impl" ] && run_args+=(--impl "$impl")
[ -n "$kernel" ] && run_args+=(--kernel "$kernel")
[ -n "$only" ] && run_args+=(--only "$only")
force_args=()
[ -n "$impl" ] && force_args+=(--impl "$impl")
[ -n "$kernel" ] && force_args+=(--kernel "$kernel")
echo "== self tests"
"$bin" --test ${force_args[@]+"${force_args[@]}"} | sed 's/^/   /'

# ---- core selection (Linux) ------------------------------------------------------------------
pin=()
if [ "$(uname -s)" = Linux ] && [ "$cpu" != none ] && command -v taskset >/dev/null 2>&1; then
  if [ "$cpu" = auto ]; then
    if command -v python3 >/dev/null 2>&1; then
      cpu=$(python3 - <<'PY'
import os, time
def cpus(s):
    out = set()
    for part in s.strip().split(","):
        if "-" in part:
            a, b = part.split("-"); out |= set(range(int(a), int(b) + 1))
        elif part:
            out.add(int(part))
    return out
allowed = set(os.sched_getaffinity(0))
try:
    allowed &= cpus(open("/sys/devices/system/cpu/online").read())
except OSError:
    pass
def snap():
    d = {}
    for line in open("/proc/stat"):
        f = line.split()
        if f[0].startswith("cpu") and f[0] != "cpu":
            v = list(map(int, f[1:])); d[int(f[0][3:])] = (sum(v), v[3] + v[4])
    return d
a = snap(); time.sleep(2); b = snap()
busy = {c: 1 - (b[c][1] - a[c][1]) / max(1, b[c][0] - a[c][0]) for c in b if c in a}
def siblings(c):
    try:
        return cpus(open(f"/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list").read())
    except OSError:
        return {c}
# least busy physical core (all online hardware threads counted), then its lowest allowed thread
best = min((c for c in allowed if c in busy),
           key=lambda c: (sum(busy.get(s, 0) for s in siblings(c)), c == 0, c))
print(best)
PY
)
    else
      cpu=$(sed -n 's/^Cpus_allowed_list:[[:space:]]*\([0-9]*\).*/\1/p' /proc/self/status)
    fi
  fi
  pin=(taskset -c "$cpu")
fi

# ---- run -------------------------------------------------------------------------------------
mkdir -p "$out_dir"
if [ -z "$tag" ]; then
  tag="$(hostname -s 2>/dev/null || hostname)_$(date +%Y%m%d-%H%M%S)"
  [ "$quick" = 1 ] && tag="${tag}_quick"
fi
log="$out_dir/$tag.log"
{
  echo "== host $(hostname) $(uname -mrs)"
  [ -r /proc/loadavg ] && echo "== load $(cut -d' ' -f1-3 /proc/loadavg)"
  if [ ${#pin[@]} -gt 0 ]; then echo "== pinned to CPU $cpu"; else echo "== not pinned"; fi
  echo "== SNOW-V: $snowv"
  ${pin[@]+"${pin[@]}"} "$bin" --out-dir "$out_dir" --tag "$tag" "${run_args[@]}"
} 2>&1 | tee "$log"

detail="$out_dir/${tag}_detail.csv"
summary="$out_dir/${tag}_summary.md"
if command -v python3 >/dev/null 2>&1; then
  python3 "$here/tools/summarize.py" -o "$summary" "$detail"
  if [ "$quick" = 0 ] && [ -z "$only" ]; then
    collect_args=()
    [ "$snowv" != off ] && collect_args+=(--snowv)
    if python3 "$here/tools/collect_paper.py" ${collect_args[@]+"${collect_args[@]}"} -o "$out_dir/${tag}_paper.csv" \
         "$(hostname -s 2>/dev/null || hostname)=$detail" 2>"$out_dir/${tag}_paper.err"; then
      rm -f "$out_dir/${tag}_paper.err"
      echo "== paper matrix complete: $out_dir/${tag}_paper.csv"
    else
      echo "== paper collector: $(cat "$out_dir/${tag}_paper.err")"
    fi
  fi
  echo "== summary: $summary"
else
  echo "== python3 not found: no Markdown summary (CSV files are complete)"
fi
echo "== files: $log, $out_dir/${tag}_speed.csv, $detail"
