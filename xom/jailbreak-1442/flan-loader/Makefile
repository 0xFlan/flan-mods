# SPDX-License-Identifier: GPL-3.0-or-later
# RetailStack own GPL K5 loader tree for Flan's Jailbreak v1 (PS5 14.42
# hybrid build).  Host checks only; no console contact and no console blob
# claim.  Built host artifacts go under retail-stack/build/jailbreak-1442/
# flan-loader/.
HOST_CC ?= clang
HOST_CFLAGS ?= -std=c11 -Os -Wall -Wextra -Werror -Iinclude
HERE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
ROOT := $(abspath $(HERE)/../../..)

.PHONY: host-check test repro clean

host-check:
	$(HOST_CC) $(HOST_CFLAGS) -fsyntax-only src/rs_k5_core.c

test: host-check
	bash $(ROOT)/tests/flan_loader/run_tests.sh

repro:
	./tools/build_k5_core.sh

clean:
	rm -rf $(ROOT)/build/jailbreak-1442/flan-loader/k5_core
