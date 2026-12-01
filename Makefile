# HiAE: High-Throughput Authenticated Encryption (ROTL40 revision)
#
# The library builds every backend for the target architecture (each file
# carries its own target pragma) and selects one at runtime, so the default
# build is portable. NATIVE=1 adds -march=native; HIAE_IMPL=<name> forces a
# backend at compile time (vaes, aesni, aesni-sse, ssse3, arm-sha3, arm,
# neon-vperm, software). Assembly kernels (src/asm/*/*.S) are built on
# x86-64 and AArch64 ELF/Mach-O targets; -DHIAE_NO_ASM in CFLAGS disables them.

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O3 -Wall -Wextra
LDFLAGS ?=

ifeq ($(NATIVE),1)
  CFLAGS += -march=native
endif
ifeq ($(HIAE_IMPL),software)
  CFLAGS += -DHIAE_FORCE_SOFTWARE
else ifeq ($(HIAE_IMPL),aesni)
  CFLAGS += -DHIAE_FORCE_AESNI
else ifeq ($(HIAE_IMPL),vaes)
  CFLAGS += -DHIAE_FORCE_VAES_AVX512
else ifeq ($(HIAE_IMPL),arm)
  CFLAGS += -DHIAE_FORCE_ARM
else ifeq ($(HIAE_IMPL),arm-sha3)
  CFLAGS += -DHIAE_FORCE_ARM_SHA3
else ifeq ($(HIAE_IMPL),aesni-sse)
  CFLAGS += -DHIAE_FORCE_AESNI_SSE
else ifeq ($(HIAE_IMPL),ssse3)
  CFLAGS += -DHIAE_FORCE_SSSE3
else ifeq ($(HIAE_IMPL),neon-vperm)
  CFLAGS += -DHIAE_FORCE_NEON_VPERM
endif

ALL_CFLAGS = -std=c11 $(CFLAGS) -I include

BINDIR = bin
OBJDIR = $(BINDIR)/obj

LIB_SOURCES = src/hiae/HiAE.c src/hiae/HiAE_stream.c \
              src/hiae/HiAE_vaes_avx512.c src/hiae/HiAE_aesni.c src/hiae/HiAE_aesni_sse.c \
              src/hiae/HiAE_ssse3.c src/hiae/HiAE_arm_sha3.c src/hiae/HiAE_arm.c \
              src/hiae/HiAE_neon_vperm.c src/hiae/HiAE_software.c \
              src/hiae/kernels_x86_vaes.c src/hiae/kernels_x86_aesni.c src/hiae/kernels_arm.c
LIB_HEADERS = include/HiAE.h $(wildcard src/common/*.h src/hiae/*.h)
# Kernels of the target architecture (each .S also assembles to an empty
# object elsewhere, so an unrecognized target simply builds all of them).
HIAE_MACHINE := $(shell $(CC) -dumpmachine 2>/dev/null)
ifneq (,$(findstring x86_64,$(HIAE_MACHINE)))
  ASM_SOURCES = $(sort $(wildcard src/asm/x86_64/*.S))
else ifneq (,$(findstring aarch64,$(HIAE_MACHINE))$(findstring arm64,$(HIAE_MACHINE)))
  ASM_SOURCES = $(sort $(wildcard src/asm/aarch64/*.S))
else
  ASM_SOURCES = $(sort $(wildcard src/asm/x86_64/*.S src/asm/aarch64/*.S))
endif
ASM_HEADERS = src/asm/hiae_asm.h src/common/hiae_asm_config.h $(wildcard src/asm/*/*.inc)
LIB_OBJECTS = $(LIB_SOURCES:src/hiae/%.c=$(OBJDIR)/%.o) $(ASM_SOURCES:src/asm/%.S=$(OBJDIR)/asm/%.o)
LIB         = $(BINDIR)/libhiae.a

TEST_HEADERS = test/test_common.h test/vectors/rotl40.h
TESTS        = $(BINDIR)/test_vectors $(BINDIR)/func_test $(BINDIR)/test_stream
APPS         = $(BINDIR)/HiAE-MAC $(BINDIR)/HiAE-File-AEAD
TARGETS      = $(LIB) $(TESTS) $(BINDIR)/perf_test $(BINDIR)/hiae_bench $(APPS)

all: $(TARGETS)

$(OBJDIR):
	@mkdir -p $(OBJDIR)

$(OBJDIR)/%.o: src/hiae/%.c $(LIB_HEADERS) | $(OBJDIR)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

$(OBJDIR)/asm/%.o: src/asm/%.S $(ASM_HEADERS) | $(OBJDIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJECTS)
	@rm -f $@
	$(AR) rcs $@ $^

$(BINDIR)/test_vectors: test/test_vectors.c $(TEST_HEADERS) $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/func_test: test/function_test.c $(TEST_HEADERS) $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/test_stream: test/test_stream.c $(TEST_HEADERS) $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/perf_test: test/performance_test.c $(TEST_HEADERS) $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/hiae_bench: test/kernel_bench.c $(TEST_HEADERS) $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

APP_COMMON = app/hiae_app.c app/hiae_app.h

$(BINDIR)/HiAE-MAC: app/HiAE-MAC.c $(APP_COMMON) $(LIB)
	$(CC) $(ALL_CFLAGS) -I app $< app/hiae_app.c $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/HiAE-File-AEAD: app/HiAE-File-AEAD.c $(APP_COMMON) $(LIB)
	$(CC) $(ALL_CFLAGS) -pthread -I app $< app/hiae_app.c $(LIB) -o $@ $(LDFLAGS) -pthread

test: $(TESTS)
	./$(BINDIR)/test_vectors
	./$(BINDIR)/test_stream
	./$(BINDIR)/func_test

test-vectors: $(BINDIR)/test_vectors
	./$(BINDIR)/test_vectors

# Command-line tools: file format, round trips, tampering, legacy files, MAC (test/test_apps.sh;
# python3 checks the format against test/hiae_ref.py).
test-apps: $(APPS)
	sh test/test_apps.sh $(BINDIR)

# Regenerate the ROTL40 vectors with the Python reference and compare.
test-ref:
	@mkdir -p $(BINDIR)
	python3 test/hiae_ref.py $(BINDIR)/rotl40_ref.txt
	cmp $(BINDIR)/rotl40_ref.txt test/vectors/hiae_rotl40_test_vectors.txt

# Run the NEON backends on x86-64 through an SSE/AES-NI stand-in for arm_neon.h
# (logic check only: no ARM compiler, no ARM timing).
NEON_EMU_FLAGS = -std=gnu11 -O2 -Wall -Wextra -maes -mssse3 -DHIAE_NEON_EMULATION \
                 -I include -I test/neon_emu
neon-emu:
	@mkdir -p $(BINDIR)
	$(CC) $(NEON_EMU_FLAGS) test/neon_emu/neon_emu_test.c src/hiae/HiAE_arm.c \
	  src/hiae/HiAE_arm_sha3.c src/hiae/HiAE_neon_vperm.c -o $(BINDIR)/neon_emu_test
	./$(BINDIR)/neon_emu_test

# Check that the generated kernels match their generators: every
# tools/asmgen/gen_*.py writes <outdir>/<arch>/<file>.S for its files.
check-asm:
	@rm -rf $(BINDIR)/asmcheck && mkdir -p $(BINDIR)/asmcheck
	@set -e; for g in tools/asmgen/gen_*.py; do \
	  [ -e "$$g" ] || continue; echo "python3 -B $$g --outdir $(BINDIR)/asmcheck"; \
	  python3 -B "$$g" --outdir $(BINDIR)/asmcheck; done
	@set -e; n=0; for f in $$(cd $(BINDIR)/asmcheck && find . -name '*.S' | sort); do \
	  cmp "$(BINDIR)/asmcheck/$$f" "src/asm/$$f"; n=$$((n+1)); done; \
	  echo "check-asm: $$n generated file(s) match src/asm"

benchmark bench:
	$(MAKE) -C bench bench

bench-test:
	$(MAKE) -C bench test

# HiAE and every baseline in four modes on this machine (bench/run_all.sh --help).
bench-all:
	bench/run_all.sh $(BENCH_ALL_ARGS)

clean:
	rm -rf $(BINDIR)

help:
	@echo "HiAE Makefile targets:"
	@echo "  make [all]          library (bin/libhiae.a), tests, perf_test, apps"
	@echo "  make test           known-answer, streaming and functional tests (all backends)"
	@echo "  make test-ref       regenerate the vectors with the Python reference"
	@echo "  make test-apps      HiAE-File-AEAD and HiAE-MAC (formats, tampering, legacy files)"
	@echo "  make neon-emu       NEON backend logic check on x86-64"
	@echo "  make check-asm      verify generated assembly kernels (src/asm)"
	@echo "  make benchmark      comparison with other ciphers (bench/)"
	@echo "  make bench-test     benchmark self-tests"
	@echo "  make bench-all      HiAE + all baselines, enc/dec/seal/open (bench/run_all.sh)"
	@echo "  make clean"
	@echo "Variables: NATIVE=1, CC, CFLAGS,"
	@echo "  HIAE_IMPL=vaes|aesni|aesni-sse|ssse3|arm-sha3|arm|neon-vperm|software"

perf_test: $(BINDIR)/perf_test
hiae_bench: $(BINDIR)/hiae_bench
func_test: $(BINDIR)/func_test
test_vectors: $(BINDIR)/test_vectors
test_stream: $(BINDIR)/test_stream
HiAE-MAC: $(BINDIR)/HiAE-MAC
HiAE-File-AEAD: $(BINDIR)/HiAE-File-AEAD

.PHONY: all test test-vectors test-apps test-ref neon-emu check-asm bench benchmark bench-test bench-all clean help \
        perf_test hiae_bench func_test test_vectors test_stream HiAE-MAC HiAE-File-AEAD
