# RetailStack GTA VI key snapshot builder (userland only; GPL-3.0-or-later).
# Input: /data/rs/key-plan.txt (small host-written plan with VA offsets).
# Output: /data/rs/ORGTAVIK-PPSA01547-01003001.bin (mode 0600), result JSON, log.
# No kernel helper is called by rs_keydump.c. Build output goes to ../../build/keydump/.

PS5_PAYLOAD_SDK ?= /tmp/ps5-sdk-nxg-build
LLVM_CONFIG     ?= /opt/homebrew/opt/llvm/bin/llvm-config
HOST_CC         ?= clang
override BUILD_DIR := ../../build/keydump
override ELF       := $(BUILD_DIR)/rs_keydump.elf
override SRC       := rs_keydump.c

.PHONY: all host-check sha256 clean

all: $(ELF)

$(ELF): $(SRC)
	@if [ ! -x "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" ] || \
	    [ ! -f "$(PS5_PAYLOAD_SDK)/toolchain/prospero.mk" ] || \
	    [ ! -d "$(PS5_PAYLOAD_SDK)/target/lib" ]; then \
	    echo "PS5 payload SDK (sdk-nxg) not usable at $(PS5_PAYLOAD_SDK); set PS5_PAYLOAD_SDK."; \
	    exit 2; \
	fi
	@mkdir -p "$(BUILD_DIR)"
	LLVM_BIN="$$($(LLVM_CONFIG) --bindir 2>/dev/null || true)"; \
	PATH="$$LLVM_BIN:$$PATH" LLVM_CONFIG="$(LLVM_CONFIG)" \
	    "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -O2 -Wall -Wextra -Werror \
	    -std=gnu11 -o "$@" $(SRC)

host-check:
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -fsyntax-only $(SRC)

sha256: $(ELF)
	shasum -a 256 "$(ELF)"

clean:
	rm -rf "$(BUILD_DIR)"
