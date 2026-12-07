#pragma once

#include "common.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

namespace stackflow {

struct ProcessResult {
    string stdout_text;
    string stderr_text;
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
    string raw_output;
};

class Harness {
public:
    static ProcessResult run_binary(const string& binary_path,
                                    const vector<string>& args);

    static FrameSnapshot execute_stack_test(const string& binary_path,
                                            const string& target_name,
                                            const TestPayload& payload);

    static Ret2WinProbe probe_ret2win(const string& binary_path);

    static Ret2WinResult run_ret2win_payload(const string& binary_path,
                                             const string& hex_payload);

    static string build_ret2win_hex_payload(size_t rip_offset,
                                            uintptr_t target_addr,
                                            uint8_t pad_byte = 0x41U);
};

}  // namespace stackflow
