# RetailStack Rest Mode wake supervisor (userland only; GPL-3.0-or-later).
# Builds with the sdk-nxg snapshot used by the vendored loader base.
# No kernel helper is called by rs_wake_supervisor.c or rs_wake_target.c.
# Output goes to retail-stack/build/jailbreak-1442/wake/.

PS5_PAYLOAD_SDK ?= /tmp/ps5-sdk-nxg-build
LLVM_CONFIG     ?= /opt/homebrew/opt/llvm/bin/llvm-config
HOST_CC         ?= clang
BUILD_DIR       := ../../../build/jailbreak-1442/wake
SUPERVISOR_ELF  := $(BUILD_DIR)/rs_wake_supervisor.elf
TARGET_ELF      := $(BUILD_DIR)/rs_wake_target.elf
TEST_SUPERVISOR_ELF := $(BUILD_DIR)/rs_wake_supervisor_test.elf

.PHONY: all test-supervisor host-check sha256 clean

all: $(SUPERVISOR_ELF) $(TARGET_ELF)

test-supervisor: $(TEST_SUPERVISOR_ELF)

define check-sdk
	@if [ ! -x "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" ] || \
	    [ ! -f "$(PS5_PAYLOAD_SDK)/toolchain/prospero.mk" ] || \
	    [ ! -d "$(PS5_PAYLOAD_SDK)/target/lib" ]; then \
	    echo "PS5 payload SDK (sdk-nxg) not usable at $(PS5_PAYLOAD_SDK); set PS5_PAYLOAD_SDK."; \
	    exit 2; \
	fi
	@mkdir -p "$(BUILD_DIR)"
endef

define ps5-compile
	LLVM_BIN="$$($(LLVM_CONFIG) --bindir 2>/dev/null || true)"; \
	PATH="$$LLVM_BIN:$$PATH" LLVM_CONFIG="$(LLVM_CONFIG)" \
	    "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -O2 -Wall -Wextra -Werror \
	    -std=gnu11 -Wl,--build-id=none -o "$@"
endef

$(SUPERVISOR_ELF): rs_wake_supervisor.c
	$(check-sdk)
	$(ps5-compile) rs_wake_supervisor.c

$(TARGET_ELF): rs_wake_target.c
	$(check-sdk)
	$(ps5-compile) rs_wake_target.c

# Test supervisor: pins the harmless test target by its built size and SHA-256.
# It may only load /data/rs_wake_target.elf.  The default build above stays
# pinned to /data/rs/payloads/autoload.elf and the 2,961,104-byte autoloader.
$(TEST_SUPERVISOR_ELF): rs_wake_supervisor.c $(TARGET_ELF)
	$(check-sdk)
	@TEST_SHA=$$(shasum -a 256 "$(TARGET_ELF)" | awk '{print $$1}'); \
	TEST_SIZE=$$(wc -c < "$(TARGET_ELF)" | tr -d ' '); \
	LLVM_BIN="$$($(LLVM_CONFIG) --bindir 2>/dev/null || true)"; \
	PATH="$$LLVM_BIN:$$PATH" LLVM_CONFIG="$(LLVM_CONFIG)" \
	    "$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -O2 -Wall -Wextra -Werror \
	    -std=gnu11 -Wl,--build-id=none -DRS_WAKE_TEST_TARGET=1 \
	    -DRS_WAKE_TARGET_SIZE="$$TEST_SIZE" \
	    -DRS_WAKE_TARGET_SHA256="\"$$TEST_SHA\"" \
	    -o "$@" rs_wake_supervisor.c

# Host syntax check only: PS5 libc calls are declared but not linked.
host-check:
	$(HOST_CC) -std=gnu11 -Wall -Wextra -Werror -fsyntax-only rs_wake_supervisor.c rs_wake_target.c

sha256: all test-supervisor
	cd "$(BUILD_DIR)" && \
	for f in rs_wake_supervisor.elf rs_wake_target.elf rs_wake_supervisor_test.elf; do \
	    shasum -a 256 "$$f" > "$$f.sha256"; \
	done && \
	shasum -a 256 rs_wake_supervisor.elf rs_wake_target.elf rs_wake_supervisor_test.elf

clean:
	rm -rf "$(BUILD_DIR)"
