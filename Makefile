# HiAE: High-Throughput Authenticated Encryption (ROTL40 revision)
#
# The library builds every backend for the target architecture (each file
# carries its own target pragma) and selects one at runtime, so the default
# build is portable. NATIVE=1 adds -march=native; HIAE_IMPL=<name> forces a
# backend at compile time (vaes, aesni, aesni-sse, ssse3, arm-sha3, arm,
# neon-vperm, software).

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
              src/hiae/HiAE_neon_vperm.c src/hiae/HiAE_software.c
LIB_HEADERS = include/HiAE.h $(wildcard src/common/*.h src/hiae/*.h src/hiae/asm/*.h)
LIB_OBJECTS = $(LIB_SOURCES:src/hiae/%.c=$(OBJDIR)/%.o)
LIB         = $(BINDIR)/libhiae.a

TEST_HEADERS = test/test_common.h test/vectors/rotl40.h
TESTS        = $(BINDIR)/test_vectors $(BINDIR)/func_test $(BINDIR)/test_stream
APPS         = $(BINDIR)/HiAE-MAC $(BINDIR)/HiAE-File-AEAD
TARGETS      = $(LIB) $(TESTS) $(BINDIR)/perf_test $(APPS)

all: $(TARGETS)

$(OBJDIR):
	@mkdir -p $(OBJDIR)

$(OBJDIR)/%.o: src/hiae/%.c $(LIB_HEADERS) | $(OBJDIR)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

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

$(BINDIR)/HiAE-MAC: app/HiAE-MAC.c $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

$(BINDIR)/HiAE-File-AEAD: app/HiAE-File-AEAD.c $(LIB)
	$(CC) $(ALL_CFLAGS) $< $(LIB) -o $@ $(LDFLAGS)

test: $(TESTS)
	./$(BINDIR)/test_vectors
	./$(BINDIR)/test_stream
	./$(BINDIR)/func_test

test-vectors: $(BINDIR)/test_vectors
	./$(BINDIR)/test_vectors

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

# Check that the asm headers match their generators.
check-asm:
	@mkdir -p $(BINDIR)
	python3 tools/gen_tsr_asm.py $(BINDIR)/hiae_tsr_asm.h
	python3 tools/gen_aesni_dec_asm.py $(BINDIR)/hiae_aesni_dec_asm.h
	cmp $(BINDIR)/hiae_tsr_asm.h src/hiae/asm/hiae_tsr_asm.h
	cmp $(BINDIR)/hiae_aesni_dec_asm.h src/hiae/asm/hiae_aesni_dec_asm.h

benchmark bench:
	$(MAKE) -C bench bench

bench-test:
	$(MAKE) -C bench test

clean:
	rm -rf $(BINDIR)

help:
	@echo "HiAE Makefile targets:"
	@echo "  make [all]          library (bin/libhiae.a), tests, perf_test, apps"
	@echo "  make test           known-answer, streaming and functional tests (all backends)"
	@echo "  make test-ref       regenerate the vectors with the Python reference"
	@echo "  make neon-emu       NEON backend logic check on x86-64"
	@echo "  make check-asm      verify generated asm headers"
	@echo "  make benchmark      comparison with other ciphers (bench/)"
	@echo "  make bench-test     benchmark self-tests"
	@echo "  make clean"
	@echo "Variables: NATIVE=1, CC, CFLAGS,"
	@echo "  HIAE_IMPL=vaes|aesni|aesni-sse|ssse3|arm-sha3|arm|neon-vperm|software"

perf_test: $(BINDIR)/perf_test
func_test: $(BINDIR)/func_test
test_vectors: $(BINDIR)/test_vectors
test_stream: $(BINDIR)/test_stream
HiAE-MAC: $(BINDIR)/HiAE-MAC
HiAE-File-AEAD: $(BINDIR)/HiAE-File-AEAD

.PHONY: all test test-vectors test-ref neon-emu check-asm bench benchmark bench-test clean help \
        perf_test func_test test_vectors test_stream HiAE-MAC HiAE-File-AEAD
