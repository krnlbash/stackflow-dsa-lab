#include "core/OverflowDemo.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace stackflow {

namespace {

// The 16-byte buffer and the two values that sit right after it in memory.
// tail[] is spare headroom so the demo inputs can never run past this struct,
// which is what keeps the whole demonstration safe to run.
struct FrameContext {
    char buffer[16];
    uint32_t auth_flag;
    uint32_t canary_guard;
    uint8_t tail[32];
};

}  // namespace

FrameSnapshot run_vuln_frame(const TestPayload& payload) {
    FrameContext ctx{};
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.auth_flag = 0x00000000U;
    ctx.canary_guard = kDefaultCanaryMagic;

    const std::string& input = payload.data;
    const size_t input_len = input.size();

    // Unchecked copy: this writes one byte per character with NO check that the
    // index stays inside buffer[16]. When the input is longer than 16 bytes the
    // extra bytes spill over into auth_flag, and then into canary_guard.
    char* dst = ctx.buffer;
    for (size_t i = 0; i < input_len; ++i) {
        dst[i] = input[i];
    }

    const char* status = "INTACT";
    if (ctx.auth_flag != 0U && ctx.canary_guard != kDefaultCanaryMagic) {
        status = "OVERFLOW_CORRUPTED";
    } else if (ctx.auth_flag != 0U) {
        status = "AUTH_BYPASSED";
    } else if (ctx.canary_guard != kDefaultCanaryMagic) {
        status = "CANARY_CORRUPTED";
    }

    FrameSnapshot snap;
    snap.test_id = payload.id;
    snap.target_name = "vuln_stack";
    snap.input_length = input_len;
    snap.buffer_addr = reinterpret_cast<uintptr_t>(&ctx.buffer);
    snap.flag_addr = reinterpret_cast<uintptr_t>(&ctx.auth_flag);
    snap.canary_addr = reinterpret_cast<uintptr_t>(&ctx.canary_guard);
    snap.auth_flag_val = ctx.auth_flag;
    snap.canary_val = ctx.canary_guard;
    snap.exit_code = 0;
    snap.crash_signal = 0;
    snap.status = status;

    // First 24 bytes = buffer[16] + auth_flag[4] + canary_guard[4], for the hex view.
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&ctx);
    snap.raw_frame_bytes.assign(raw, raw + 24);

    return snap;
}

}  // namespace stackflow
