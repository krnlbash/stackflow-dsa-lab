#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace stackflow {

constexpr uint32_t kDefaultCanaryMagic = 0xCAFEBABEU;

struct FrameSnapshot {
    int test_id = 0;
    std::string target_name;
    size_t input_length = 0;
    uintptr_t buffer_addr = 0;
    uintptr_t flag_addr = 0;
    uintptr_t canary_addr = 0;
    uint32_t auth_flag_val = 0;
    uint32_t canary_val = kDefaultCanaryMagic;
    int exit_code = 0;
    int crash_signal = 0;
    std::vector<uint8_t> raw_frame_bytes;
    std::string status;

    bool is_corrupted() const {
        return auth_flag_val != 0U ||
               canary_val != kDefaultCanaryMagic ||
               crash_signal != 0 ||
               status == "AUTH_BYPASSED" ||
               status == "CANARY_CORRUPTED" ||
               status == "OVERFLOW_CORRUPTED" ||
               status == "CRASHED_SIGNAL";
    }
};

struct TestPayload {
    int id = 0;
    std::string label;
    std::string data;
    bool is_hex_mode = false;
};

// A single step in a simple CPU instruction trace (used to demonstrate the FIFO queue).
struct InstructionEvent {
    int step_num = 0;
    std::string mnemonic;   // e.g. "CALL", "MOV", "RET"
    uintptr_t address = 0;
    std::string detail;
};

}  // namespace stackflow
