#include "common.hpp"
#include "dsa/FixedArray.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace std;

namespace {

struct SafeFrameContext {
    stackflow::FixedArray<char, 16> buffer;
    uint32_t auth_flag;
    uint32_t canary_guard;
};

unsigned long long to_addr(const void* ptr) {
    return static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(ptr));
}

void print_hex_bytes(const uint8_t* ptr, size_t byte_count) {
    for (size_t i = 0; i < byte_count; ++i) {
        printf("%02x", static_cast<unsigned>(ptr[i]));
    }
}

__attribute__((noinline)) int run_safe_frame(const char* input) {
    SafeFrameContext ctx;
    ctx.buffer.fill('\0');
    ctx.auth_flag = 0x00000000U;
    ctx.canary_guard = stackflow::kDefaultCanaryMagic;

    asm volatile("" : : "r"(&ctx) : "memory");

    const size_t input_len = strlen(input);
    bool blocked = false;

    // O(1) per-character bounds check prevents writes at or beyond index 16.
    for (size_t i = 0; i <= input_len; ++i) {
        if (!ctx.buffer.write_checked(i, input[i])) {
            blocked = true;
            ctx.buffer.write_checked(ctx.buffer.capacity() - 1, '\0');
            break;
        }
    }

    const char* status = blocked ? "BLOCKED_BY_BOUNDS_CHECK" : "INTACT";

    printf("ADDR_BUFFER=0x%llx\n", to_addr(ctx.buffer.raw_ptr()));
    printf("ADDR_FLAG=0x%llx\n", to_addr(&ctx.auth_flag));
    printf("ADDR_CANARY=0x%llx\n", to_addr(&ctx.canary_guard));
    printf("VAL_FLAG=0x%08x\n", ctx.auth_flag);
    printf("VAL_CANARY=0x%08x\n", ctx.canary_guard);
    printf("INPUT_LEN=%zu\n", input_len);
    printf("BOUNDS_CHECKS=%zu\n", ctx.buffer.bounds_checks());

    const vector<uint8_t> buf_bytes = ctx.buffer.to_bytes();
    printf("RAW_BYTES=");
    print_hex_bytes(buf_bytes.data(), buf_bytes.size());
    print_hex_bytes(reinterpret_cast<const uint8_t*>(&ctx.auth_flag), sizeof(ctx.auth_flag));
    print_hex_bytes(reinterpret_cast<const uint8_t*>(&ctx.canary_guard), sizeof(ctx.canary_guard));
    printf("\n");
    printf("STATUS=%s\n", status);
    fflush(stdout);

    return blocked ? 2 : 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <payload_string>\n", argv[0]);
        return 1;
    }
    return run_safe_frame(argv[1]);
}
