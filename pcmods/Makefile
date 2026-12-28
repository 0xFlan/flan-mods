ifeq ($(PS5_PAYLOAD_SDK),)
$(error set PS5_PAYLOAD_SDK to your ps5-payload-sdk folder)
endif
BUILD := $(or $(TMPDIR),/tmp)

# Pick an installed LLVM and a matching ld.lld. Homebrew ships lld as a
# separate formula, so $LLVM/ld.lld is often absent.
LLVM_CONFIG ?= $(shell for c in "$$(brew --prefix llvm 2>/dev/null)/bin/llvm-config" "$$(brew --prefix llvm@20 2>/dev/null)/bin/llvm-config" "$$(brew --prefix llvm@18 2>/dev/null)/bin/llvm-config" /usr/lib/llvm-18/bin/llvm-config /usr/lib/llvm-20/bin/llvm-config /usr/lib/llvm/bin/llvm-config /usr/bin/llvm-config; do [ -x "$$c" ] && echo "$$c" && break; done)
ifeq ($(LLVM_CONFIG),)
$(error set LLVM_CONFIG to your LLVM llvm-config)
endif
export LLVM_CONFIG
LLVM ?= $(patsubst %/,%,$(dir $(LLVM_CONFIG)))
LD ?= $(shell for c in "$(LLVM)/ld.lld" "$$(brew --prefix lld 2>/dev/null)/bin/ld.lld" "$$(brew --prefix lld@22 2>/dev/null)/bin/ld.lld" "$$(brew --prefix lld@18 2>/dev/null)/bin/ld.lld" "$$(command -v ld.lld 2>/dev/null)"; do [ -n "$$c" ] && [ -x "$$c" ] && echo "$$c" && break; done)
ifeq ($(LD),)
$(error set LD to an LLVM ld.lld)
endif
export LLVM LD

all:
	@[ -d ref/stb ] || { echo "run ./dependencies.sh first"; exit 1; }
	$(MAKE) -C payload vimodloader PS5_PAYLOAD_SDK="$(abspath $(PS5_PAYLOAD_SDK))" TMPDIR="$(BUILD)"
	@ls -l out/consola/vimodloader/*.elf

.PHONY: all
