CXX = g++

MAIN_FLAGS = -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude
VULN_FLAGS = -std=c++17 -O0 -fno-stack-protector -no-pie -fno-builtin-memcpy -fno-builtin-strcpy -g -Iinclude
SAFE_FLAGS = -std=c++17 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Iinclude

BIN_DIR = bin

DSA_SRCS = src/dsa/CallStack.cpp \
           src/dsa/SnapshotList.cpp \
           src/dsa/ExecQueue.cpp \
           src/dsa/CallTree.cpp

CORE_SRCS = src/core/Harness.cpp \
            src/core/Visualizer.cpp

LAB_SRCS = src/main.cpp $(DSA_SRCS) $(CORE_SRCS)
TEST_SRCS = tests/test_dsa.cpp $(DSA_SRCS)

TARGETS = $(BIN_DIR)/dsa_lab \
          $(BIN_DIR)/vuln_stack \
          $(BIN_DIR)/fixed_stack \
          $(BIN_DIR)/ret2win_lab \
          $(BIN_DIR)/test_dsa

.PHONY: all test check-mitigations clean

all: $(TARGETS)

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BIN_DIR)/dsa_lab: $(LAB_SRCS) | $(BIN_DIR)
	$(CXX) $(MAIN_FLAGS) $(LAB_SRCS) -o $@

$(BIN_DIR)/vuln_stack: targets/vuln_stack.cpp | $(BIN_DIR)
	$(CXX) $(VULN_FLAGS) targets/vuln_stack.cpp -o $@

$(BIN_DIR)/fixed_stack: targets/fixed_stack.cpp | $(BIN_DIR)
	$(CXX) $(SAFE_FLAGS) targets/fixed_stack.cpp -o $@

$(BIN_DIR)/ret2win_lab: targets/ret2win_lab.cpp | $(BIN_DIR)
	$(CXX) $(VULN_FLAGS) targets/ret2win_lab.cpp -o $@

$(BIN_DIR)/test_dsa: $(TEST_SRCS) | $(BIN_DIR)
	$(CXX) $(MAIN_FLAGS) $(TEST_SRCS) -o $@

test: $(BIN_DIR)/test_dsa
	./$(BIN_DIR)/test_dsa

check-mitigations: $(BIN_DIR)/vuln_stack $(BIN_DIR)/fixed_stack $(BIN_DIR)/ret2win_lab
	@echo "=== Checking ELF Stack Canary (__stack_chk_fail) & PIE Mitigations ==="
	@if readelf -s $(BIN_DIR)/fixed_stack | grep -q "__stack_chk_fail"; then \
		echo "[OK] bin/fixed_stack: __stack_chk_fail present (-fstack-protector-strong)"; \
	else \
		echo "[FAIL] bin/fixed_stack missing __stack_chk_fail"; exit 1; \
	fi
	@if readelf -s $(BIN_DIR)/vuln_stack | grep -q "__stack_chk_fail"; then \
		echo "[FAIL] bin/vuln_stack unexpectedly has __stack_chk_fail"; exit 1; \
	else \
		echo "[OK] bin/vuln_stack: no stack canary (-fno-stack-protector)"; \
	fi
	@if readelf -h $(BIN_DIR)/fixed_stack | grep -q "DYN"; then \
		echo "[OK] bin/fixed_stack: ET_DYN PIE enabled (-fPIE -pie)"; \
	else \
		echo "[FAIL] bin/fixed_stack is not PIE"; exit 1; \
	fi
	@if readelf -h $(BIN_DIR)/ret2win_lab | grep -q "EXEC"; then \
		echo "[OK] bin/ret2win_lab: ET_EXEC non-PIE (-no-pie)"; \
	else \
		echo "[FAIL] bin/ret2win_lab is not ET_EXEC"; exit 1; \
	fi

clean:
	rm -rf $(BIN_DIR) *.o *.out
