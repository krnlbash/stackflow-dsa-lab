CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude

BIN_DIR = bin

DSA_SRCS = src/dsa/CallStack.cpp \
           src/dsa/SnapshotList.cpp \
           src/dsa/ExecQueue.cpp

CORE_SRCS = src/core/Visualizer.cpp

DEMO_SRCS = targets/vuln_stack.cpp \
            targets/fixed_stack.cpp

LAB_SRCS = src/main.cpp $(DSA_SRCS) $(CORE_SRCS) $(DEMO_SRCS)
TEST_SRCS = tests/test_dsa.cpp $(DSA_SRCS)

.PHONY: all test run clean

all: $(BIN_DIR)/dsa_lab $(BIN_DIR)/test_dsa

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BIN_DIR)/dsa_lab: $(LAB_SRCS) | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(LAB_SRCS) -o $@

$(BIN_DIR)/test_dsa: $(TEST_SRCS) | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) -o $@

# Build and run the unit tests (expect 4x [PASS]).
test: $(BIN_DIR)/test_dsa
	./$(BIN_DIR)/test_dsa

# Build and launch the interactive lab.
run: $(BIN_DIR)/dsa_lab
	./$(BIN_DIR)/dsa_lab

clean:
	rm -rf $(BIN_DIR) *.o *.out
