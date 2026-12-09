#pragma once

#include "common.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace stackflow {

struct ProcessResult {
    std::string stdout_text;
    std::string stderr_text;
    int exit_code = 0;
    int crash_signal = 0;
    bool launched = false;
};

struct Ret2WinProbe {
    uintptr_t main_addr = 0;
    uintptr_t proc_addr = 0;
    uintptr_t frame_rbp = 0;
    uintptr_t buf_addr = 0;
    uintptr_t orig_rip = 0;
    uintptr_t target_addr = 0;
    size_t rip_offset = 0;
    bool success = false;
};

struct Ret2WinResult {
    bool hijacked = false;
    bool returned_normally = false;
    int exit_code = 0;
    int crash_signal = 0;
    size_t input_length = 0;
    std::string raw_output;
};

class Harness {
public:
    static ProcessResult run_binary(const std::string& binary_path,
                                    const std::vector<std::string>& args);

    static FrameSnapshot execute_stack_test(const std::string& binary_path,
                                            const std::string& target_name,
                                            const TestPayload& payload);

    static Ret2WinProbe probe_ret2win(const std::string& binary_path);

    static Ret2WinResult run_ret2win_payload(const std::string& binary_path,
                                             const std::string& hex_payload);

    static std::string build_ret2win_hex_payload(size_t rip_offset,
                                                 uintptr_t target_addr,
                                                 uint8_t pad_byte = 0x41U);
};

}  // namespace stackflow
