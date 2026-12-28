# RetailStack T2 controlled-lab payload (SOURCE ONLY; NOT LOADED).
# GPL-3.0-or-later. This Makefile builds an own-process lab payload only.
# It must never be loaded on a console without gate T2 source audit and
# explicit user approval.

PS5_PAYLOAD_SDK ?= /tmp/ps5-sdk-1440
LLVM_CONFIG     ?= /opt/homebrew/opt/llvm/bin/llvm-config
HOST_CC         ?= clang
PYTHON ?= python3.11
override ELF    := rs_t2_lab.elf
override SRC    := t2_lab.c t2_sys.c t2_plan.c
override HDR    := t2_plan.h t2_sys.h

.PHONY: all host-test check clean

all: $(ELF)

$(ELF): check $(SRC) $(HDR)
	@if [ ! -x "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" ] || \
	    [ ! -f "$(PS5_PAYLOAD_SDK)/toolchain/prospero.mk" ] || \
	    [ ! -d "$(PS5_PAYLOAD_SDK)/target/lib" ]; then \
	    echo "PS5 payload SDK not usable at $(PS5_PAYLOAD_SDK); set PS5_PAYLOAD_SDK to a full SDK checkout."; \
	    exit 2; \
	fi
	LLVM_BIN="$$($(LLVM_CONFIG) --bindir 2>/dev/null || true)"; \
	PATH="$$LLVM_BIN:$$PATH" LLVM_CONFIG="$(LLVM_CONFIG)" \
	    "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -O2 -g -Wall -Wextra -Werror \
	    -std=gnu11 -o "$@" $(SRC)

# Host tests cover the source audit and t2_plan.c (no SDK, no console).
host-test:
	../../tests/t2_host/run_tests.sh

# Offline source audit + host tests. Does not build for or touch a console.
check:
	$(PYTHON) -I audit.py
	../../tests/t2_host/run_tests.sh

clean:
	rm -f rs_t2_lab.elf
