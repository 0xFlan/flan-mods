# RetailStack title launcher payload (userland only; GPL-3.0-or-later).
# Builds with the sdk-nxg snapshot used by the vendored MIT loader base.
# No kernel helper is called by rs_launch.c.  Output goes to ../../build/launch/.

PS5_PAYLOAD_SDK ?= /tmp/ps5-sdk-nxg-build
LLVM_CONFIG     ?= /opt/homebrew/opt/llvm/bin/llvm-config
HOST_CC         ?= clang
override BUILD_DIR := ../../build/launch
override ELF       := $(BUILD_DIR)/rs_launch.elf
override SRC       := rs_launch.c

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
	    -std=gnu11 -o "$@" $(SRC) -lSceSystemService -lSceUserService

# Host syntax check only: the PS5 externs are never linked on the host.
host-check:
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -fsyntax-only $(SRC)

sha256: $(ELF)
	shasum -a 256 "$(ELF)"

clean:
	rm -rf "$(BUILD_DIR)"
