ifeq ($(origin CC),default)
  CC := $(shell command -v cc >/dev/null 2>&1 && echo cc || echo gcc)
endif
PYTHON ?= python3

UNAME_M := $(shell uname -m)
ifneq (,$(filter $(UNAME_M),x86_64 amd64))
  MARCH ?= native
  ARCHFLAGS ?= -march=$(MARCH) -maes
else ifneq (,$(filter $(UNAME_M),aarch64 arm64))
  # flags chosen by test compiles in tools/archflags.sh (-mcpu=native first); MARCH=... forces -march=$(MARCH)
  ifeq ($(origin ARCHFLAGS),undefined)
    ARCHFLAGS := $(shell sh tools/archflags.sh "$(CC)" "$(MARCH)")
  endif
  ifeq ($(strip $(ARCHFLAGS)),FAIL)
    $(error $(CC) cannot compile NEON AES code; set MARCH (e.g. MARCH=armv8.2-a+crypto) or CC)
  endif
  ifeq ($(MARCH),)
    MARCH := $(if $(strip $(ARCHFLAGS)),$(subst =,-,$(patsubst -%,%,$(strip $(ARCHFLAGS)))),default)
  endif
else
  $(error Unsupported architecture $(UNAME_M): needs x86-64 with AES-NI or ARM64 with the crypto extensions)
endif

ifeq ($(OS),Windows_NT)
  EXE := .exe
endif

FLAVOR := $(subst +,_,$(MARCH))
BIN := bin/hiae_bench_$(FLAVOR)$(if $(filter 1,$(SNOWV)),_snowv)$(if $(filter ref,$(SNOWV)),_snowvref)$(EXE)
CFLAGS ?= -std=c11 -O3 -Wall -Wextra
DEFS := -DHIAE_BENCH_CFLAGS='"$(ARCHFLAGS)"' -DHIAE_BENCH_FLAVOR='"$(MARCH)"'
# HiAE: the library sources (all backends, selected at runtime; HIAE_IMPL=<name> forces one)
# and the assembly kernel sets of this architecture (src/asm, chosen per microarchitecture;
# HIAE_KERNEL=<name>|intrin forces one)
HIAE := $(wildcard ../src/hiae/*.c)
ifneq (,$(filter $(UNAME_M),x86_64 amd64))
  HIAE += $(sort $(wildcard ../src/asm/x86_64/*.S))
else
  HIAE += $(sort $(wildcard ../src/asm/aarch64/*.S))
endif
HIAE_KERNEL ?=
ifneq ($(strip $(HIAE_KERNEL)),)
  BENCH_ARGS += --kernel "$(HIAE_KERNEL)"
endif
HIAE_IMPL ?=
ifneq ($(strip $(HIAE_IMPL)),)
  BENCH_ARGS += --impl "$(HIAE_IMPL)"
endif
# the other ciphers: libaegis (AEGIS-128L, AEGIS-256), Rocca (ToSC 2021), Rocca-S reference code,
# OpenSSL (AES-256-GCM)
OTHERS := baselines/others.c baselines/rocca/rocca_ref.c baselines/rocca-s/rocca-s_ref.c \
          $(wildcard baselines/libaegis/src/*/*.c)
INCLUDES := -I../include -Ibaselines/libaegis/src/include -Ibaselines/rocca -Ibaselines/rocca-s
OPENSSL ?= auto
ifeq ($(OPENSSL),auto)
  SSL_CFLAGS := $(shell sh tools/openssl.sh "$(CC)" cflags)
  SSL_LIBS := $(shell sh tools/openssl.sh "$(CC)" libs)
endif
# Optional single-record comparison with SNOW-V and SNOW-V-GCM:
#   SNOWV=1    Intel IPSec MB v1.5 (x86-64; SNOWV_CFLAGS / SNOWV_LIBS for a private install)
#   SNOWV=ref  baselines/snowv/snowv_ref.c, SIMD code written from the ToSC 2019 specification
#              (ARM64 NEON AES + PMULL, or x86-64 AES-NI + PCLMULQDQ), no library needed
ifeq ($(strip $(SSL_LIBS)),)
BIN := bin/hiae_bench_$(FLAVOR)_noopenssl$(if $(filter ref,$(SNOWV)),_snowvref)$(EXE)
endif
ifeq ($(SNOWV),1)
ifeq ($(strip $(SSL_LIBS)),)
$(error SNOWV=1 requires OpenSSL development headers and libcrypto)
endif
DEFS += -DBENCH_HAVE_SNOWV
INCLUDES += $(SNOWV_CFLAGS)
OTHERS += baselines/snowv.c
SNOWV_LIBS ?= -lIPSec_MB
else ifeq ($(SNOWV),ref)
DEFS += -DBENCH_HAVE_SNOWV
OTHERS += baselines/snowv/snowv_ref.c
SNOWV_LIBS :=
else ifneq ($(strip $(SNOWV)),)
$(error SNOWV must be 1 (Intel IPSec MB) or ref (built-in SIMD reference))
endif
DEPS := $(HIAE) ../include/HiAE.h $(wildcard ../src/common/*.h ../src/hiae/*.h ../src/asm/*.h) bench.c kat_vectors.h ../test/vectors/rotl40.h baselines/others.h $(OTHERS) $(wildcard baselines/libaegis/src/*/*.h baselines/rocca/*.h baselines/rocca-s/*.h)

all: $(BIN)

$(BIN): $(DEPS)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(ARCHFLAGS) $(DEFS) $(INCLUDES) $(SSL_CFLAGS) $(HIAE) bench.c $(OTHERS) \
	  -o $@ $(SNOWV_LIBS) $(SSL_LIBS)

test: $(BIN)
	./$(BIN) --test $(if $(strip $(HIAE_IMPL)),--impl "$(HIAE_IMPL)")

bench: $(BIN)
	@mkdir -p results
	./$(BIN) --out-dir results $(BENCH_ARGS)

quick: $(BIN)
	@mkdir -p results/quick
	./$(BIN) --quick --out-dir results/quick $(BENCH_ARGS)

kat:
	$(PYTHON) tools/gen_kat.py

# Path of the benchmark binary for these settings (used by run_all.sh).
print-bin:
	@echo $(BIN)

clean:
	rm -rf bin

.PHONY: all test bench quick kat clean print-bin
