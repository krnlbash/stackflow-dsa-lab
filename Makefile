CXX ?= g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude
BIN_DIR = bin

# Hand-written data structures (FixedArray is header-only).
DSA_SRCS = src/dsa/CallStack.cpp \
           src/dsa/SnapshotList.cpp \
           src/dsa/ExecQueue.cpp \
           src/dsa/AttackTree.cpp

# One translation unit per weakness class, plus the catalogue registry.
ATTACK_SRCS = src/attacks/StackOverflow.cpp \
              src/attacks/OffByOne.cpp \
              src/attacks/UseAfterFree.cpp \
              src/attacks/DoubleFree.cpp \
              src/attacks/IntegerOverflow.cpp \
              src/attacks/FormatString.cpp \
              src/attacks/ReturnAddress.cpp \
              src/attacks/Registry.cpp

# Interactive teaching modes (guided lessons + spot-the-bug quiz).
LEARN_SRCS = src/learn/LearnMode.cpp \
             src/learn/Challenge.cpp \
             src/learn/Sandbox.cpp

LAB_SRCS  = src/main.cpp $(DSA_SRCS) $(ATTACK_SRCS) $(LEARN_SRCS)
TEST_SRCS = tests/test_dsa.cpp tests/test_attacks.cpp tests/test_learn.cpp \
            $(DSA_SRCS) $(ATTACK_SRCS) $(LEARN_SRCS)

# Genuine undefined-behaviour proofs, compiled under sanitizers (Linux/clang/gcc).
POC_SRCS = $(wildcard poc/*.c)
POC_BINS = $(patsubst poc/%.c,$(BIN_DIR)/poc_%,$(POC_SRCS))

.PHONY: all test run asan clean

all: $(BIN_DIR)/stackflow_lab $(BIN_DIR)/test_suite

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BIN_DIR)/stackflow_lab: $(LAB_SRCS) | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(LAB_SRCS) -o $@

$(BIN_DIR)/test_suite: $(TEST_SRCS) | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) -o $@

# Build and run the unit tests.
test: $(BIN_DIR)/test_suite
	./$(BIN_DIR)/test_suite

# Build and launch the interactive lab.
run: $(BIN_DIR)/stackflow_lab
	./$(BIN_DIR)/stackflow_lab

# Compile each proof-of-concept under AddressSanitizer + UBSan. Each PoC is
# expected to ABORT at runtime (the sanitizer firing is the proof), so the CI
# job runs them with that expectation.
$(BIN_DIR)/poc_%: poc/%.c | $(BIN_DIR)
	$(CC) -std=c11 -g -O1 -fno-builtin -fsanitize=address,undefined -fno-omit-frame-pointer $< -o $@

asan: $(POC_BINS)
	@echo "Built sanitizer PoCs: $(POC_BINS)"

clean:
	rm -rf $(BIN_DIR) *.o *.out
