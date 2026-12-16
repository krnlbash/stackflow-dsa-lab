#pragma once

#include "common.hpp"

namespace stackflow {

// Runs one buffer-overflow test case entirely in-process (no child processes).
//
// run_vuln_frame   copies the input into a 16-byte buffer with NO size check,
//                  so a longer-than-16-byte input overwrites the fields that sit
//                  right after the buffer (auth_flag, then canary_guard).
// run_fixed_frame  does the same job but stores the buffer in a FixedArray<char,16>
//                  and copies through its O(1) bounds-checked write, which simply
//                  refuses any write past the end of the buffer.
//
// Both return a FrameSnapshot describing what happened; neither can crash the
// program, because the demo inputs are kept well within the surrounding storage.
FrameSnapshot run_vuln_frame(const TestPayload& payload);
FrameSnapshot run_fixed_frame(const TestPayload& payload);

}  // namespace stackflow
