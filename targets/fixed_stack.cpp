#include "core/OverflowDemo.hpp"
#include "dsa/FixedArray.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace stackflow {

namespace {

// Same layout as the vulnerable version, except the buffer is a FixedArray that
// bounds-checks every write.
struct SafeFrameContext {
    FixedArray<char, 16> buffer;
    uint32_t auth_flag;
    uint32_t canary_guard;
};

}  // namespace

FrameSnapshot run_fixed_frame(const TestPayload& payload) {
    SafeFrameContext ctx;
    ctx.buffer.fill('\0');
    ctx.auth_flag = 0x00000000U;
    ctx.canary_guard = kDefaultCanaryMagic;

    const std::string& input = payload.data;
    const size_t input_len = input.size();
    bool blocked = false;

    // Same copy as the vulnerable version, but every write goes through the
    // O(1) bounds check, which refuses any index >= 16. The overflow is stopped
    // before it can touch auth_flag or canary_guard.
    for (size_t i = 0; i < input_len; ++i) {
        if (!ctx.buffer.write_checked(i, input[i])) {
            blocked = true;
            break;
        }
    }

    FrameSnapshot snap;
    snap.test_id = payload.id;
    snap.target_name = "fixed_stack";
    snap.input_length = input_len;
    snap.buffer_addr = reinterpret_cast<uintptr_t>(ctx.buffer.raw_ptr());
    snap.flag_addr = reinterpret_cast<uintptr_t>(&ctx.auth_flag);
    snap.canary_addr = reinterpret_cast<uintptr_t>(&ctx.canary_guard);
    snap.auth_flag_val = ctx.auth_flag;         // always 0: never overwritten
    snap.canary_val = ctx.canary_guard;         // always the default: never overwritten
    snap.exit_code = blocked ? 2 : 0;
    snap.crash_signal = 0;
    snap.status = blocked ? "BLOCKED_BY_BOUNDS_CHECK" : "INTACT";

    // First 24 bytes = buffer[16] + auth_flag[4] + canary_guard[4], for the hex view.
    std::vector<uint8_t> bytes = ctx.buffer.to_bytes();
    const uint8_t* flag = reinterpret_cast<const uint8_t*>(&ctx.auth_flag);
    const uint8_t* canary = reinterpret_cast<const uint8_t*>(&ctx.canary_guard);
    bytes.insert(bytes.end(), flag, flag + sizeof(ctx.auth_flag));
    bytes.insert(bytes.end(), canary, canary + sizeof(ctx.canary_guard));
    snap.raw_frame_bytes = std::move(bytes);

    return snap;
}

}  // namespace stackflow
