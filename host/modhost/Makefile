# RetailStack mod host simulator (host-only, MIT)
CC = clang
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -I../../sdk/include -I.
BUILD := build
HEADERS := rs_sim.h ../../sdk/include/rs_api.h

.PHONY: all test clean scenarios
all: $(BUILD)/rs-sim

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/rs-sim: rs_sim.c rs_sim_main.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -o $@ rs_sim.c rs_sim_main.c

$(BUILD)/test_rs_sim: rs_sim.c tests/test_rs_sim.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -Itests -o $@ rs_sim.c tests/test_rs_sim.c

test: $(BUILD)/test_rs_sim
	./$(BUILD)/test_rs_sim

scenarios: $(BUILD)/rs-sim
	./$(BUILD)/rs-sim selftest
	./$(BUILD)/rs-sim scenario denied
	./$(BUILD)/rs-sim scenario page-mod
	./$(BUILD)/rs-sim scenario timers-events
	./$(BUILD)/rs-sim scenario safe-mode
	./$(BUILD)/rs-sim scenario phase-a-vs-b

clean:
	rm -rf $(BUILD)
