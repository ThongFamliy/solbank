# SolBank — Solana-style blockchain for decentralized banking (C++17 / C11 / x86-64 asm)
CXX      ?= g++
CC       ?= gcc
OPT      ?= -O2
CXXFLAGS += -std=c++17 $(OPT) -g -Wall -Wextra -Wno-unused-parameter -pthread -Isrc/core -Isrc/crypto
CFLAGS   += -std=c11 $(OPT) -g -Wall -Wextra -D_GNU_SOURCE -Isrc/crypto
LDFLAGS  += -pthread

ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
  ifneq ($(NO_ASM),1)
    ASM_SRC  := $(wildcard src/asm/*.S)
    CFLAGS   += -DSB_HAVE_ASM
    CXXFLAGS += -DSB_HAVE_ASM
  endif
endif

BUILD := build
C_SRC   := $(wildcard src/crypto/*.c)
CXX_SRC := $(wildcard src/core/*.cpp)
OBJ := $(C_SRC:%.c=$(BUILD)/%.o) $(ASM_SRC:%.S=$(BUILD)/%.o) $(CXX_SRC:%.cpp=$(BUILD)/%.o)
LIB := $(BUILD)/libsolbank.a

BINS := $(BUILD)/solbank-validator $(BUILD)/solbank-cli $(BUILD)/solbank-genesis
TESTS := $(BUILD)/solbank-tests
BENCH := $(BUILD)/solbank-bench

all: $(BINS) $(TESTS) $(BENCH)

$(LIB): $(OBJ)
	ar rcs $@ $^

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -c $< -o $@

$(BUILD)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) -c $< -o $@

$(BUILD)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -c $< -o $@

$(BUILD)/solbank-%: $(BUILD)/src/apps/%.o $(LIB)
	$(CXX) $^ -o $@ $(LDFLAGS)

$(TESTS): $(BUILD)/tests/test_main.o $(LIB)
	$(CXX) $^ -o $@ $(LDFLAGS)

$(BENCH): $(BUILD)/bench/bench.o $(LIB)
	$(CXX) $^ -o $@ $(LDFLAGS)

test: $(TESTS)
	./$(TESTS)

bench: $(BENCH)
	./$(BENCH)

clean:
	rm -rf $(BUILD)

.PHONY: all test bench clean
.SECONDARY:
-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)
