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

class Harness {
public:
    // Runs a target program in a separate child process (fork + exec) and
    // captures its output, exit code, and crash signal.
    static ProcessResult run_binary(const std::string& binary_path,
                                    const std::vector<std::string>& args);

    // Sends one test payload to a stack target and parses its telemetry
    // output into a FrameSnapshot.
    static FrameSnapshot execute_stack_test(const std::string& binary_path,
                                            const std::string& target_name,
                                            const TestPayload& payload);
};

}  // namespace stackflow
