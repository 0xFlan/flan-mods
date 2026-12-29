# RetailStack T3 own GPU/DMA lab payload (GPL-3.0-or-later; own code).
# Default build is preflight/dry-run only; no verified 14.42 gc_abi exists.
# Output goes to retail-stack/build/jailbreak-1442/flan-gpu-lab/.
# No workload contacts a console.

PS5_PAYLOAD_SDK ?= /tmp/ps5-sdk-nxg-build
LLVM_CONFIG     ?= /opt/homebrew/opt/llvm/bin/llvm-config
HOST_CC         ?= clang
SOURCE_DATE_EPOCH ?= 1798502400
HERE            := $(CURDIR)
ROOT            := $(abspath ../../..)
BUILD_DIR       := $(ROOT)/build/jailbreak-1442/flan-gpu-lab
ELF             := $(BUILD_DIR)/rs_t3_lab.elf
SRC             := src/rs_t3_core.c src/rs_t3_mock.c src/rs_t3_fixture.c \
                   src/rs_t3_lab.c src/rs_t3_hw.c
HOST_CFLAGS     := -std=gnu11 -O2 -Wall -Wextra -Werror -Iinclude

.PHONY: all repro host-check sha256 clean

all: $(ELF)

define check-sdk
	@if [ ! -x "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" ] || \
	    [ ! -f "$(PS5_PAYLOAD_SDK)/toolchain/prospero.mk" ] || \
	    [ ! -d "$(PS5_PAYLOAD_SDK)/target/lib" ]; then \
	    echo "PS5 payload SDK (sdk-nxg) not usable at $(PS5_PAYLOAD_SDK); set PS5_PAYLOAD_SDK."; \
	    exit 2; \
	fi
	@mkdir -p "$(BUILD_DIR)"
endef

$(ELF): $(SRC) include/rs_t3_abi.h include/rs_t3_mock.h include/rs_t3_fixture.h include/rs_t3_hw.h
	$(check-sdk)
	@LLVM_BIN="$$($(LLVM_CONFIG) --bindir 2>/dev/null || true)"; \
	TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
	PATH="$$LLVM_BIN:$$PATH" LLVM_CONFIG="$(LLVM_CONFIG)" \
	    "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -O2 -Wall -Wextra -Werror \
	    -std=gnu11 -Iinclude -Wl,--build-id=none \
	    -ffile-prefix-map="$(HERE)=." -fdebug-prefix-map="$(HERE)=." \
	    -o "$@" $(SRC)
	@"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" --strip-all "$@"

repro:
	HERE="$(HERE)" ROOT="$(ROOT)" PS5_PAYLOAD_SDK="$(PS5_PAYLOAD_SDK)" \
	LLVM_CONFIG="$(LLVM_CONFIG)" SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" \
	    ./tools/build_gpu_lab.sh

host-check:
	$(HOST_CC) $(HOST_CFLAGS) -fsyntax-only $(SRC)

sha256: $(ELF)
	cd "$(BUILD_DIR)" && shasum -a 256 rs_t3_lab.elf > rs_t3_lab.elf.sha256

clean:
	rm -rf "$(BUILD_DIR)"
