#include "common.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

using namespace std;

namespace {

// packed prevents compiler padding between buffer[16] and auth_flag, ensuring
// the memory layout shown in the README and visualizer is accurate on x86_64.
struct __attribute__((packed)) FrameContext {
    char buffer[16];
    uint32_t auth_flag;
    uint32_t canary_guard;
};

unsigned long long to_addr(const void* ptr) {
    return static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(ptr));
}

__attribute__((noinline)) void run_frame(const char* input) {
    FrameContext ctx{};
    memset(ctx.buffer, 0, sizeof(ctx.buffer));
    ctx.auth_flag = 0x00000000U;
    ctx.canary_guard = stackflow::kDefaultCanaryMagic;

    const size_t input_len = strlen(input);

    // Intentional unchecked copy: overflows buffer[16] upward into auth_flag and canary_guard.
    strcpy(ctx.buffer, input);
    asm volatile("" : : "r"(&ctx) : "memory");

    const char* status = "INTACT";
    if (ctx.auth_flag != 0U && ctx.canary_guard != stackflow::kDefaultCanaryMagic) {
        status = "OVERFLOW_CORRUPTED";
    } else if (ctx.auth_flag != 0U) {
        status = "AUTH_BYPASSED";
    } else if (ctx.canary_guard != stackflow::kDefaultCanaryMagic) {
        status = "CANARY_CORRUPTED";
    }

    printf("ADDR_BUFFER=0x%llx\n", to_addr(ctx.buffer));
    printf("ADDR_FLAG=0x%llx\n", to_addr(&ctx.auth_flag));
    printf("ADDR_CANARY=0x%llx\n", to_addr(&ctx.canary_guard));
    printf("VAL_FLAG=0x%08x\n", ctx.auth_flag);
    printf("VAL_CANARY=0x%08x\n", ctx.canary_guard);
    printf("INPUT_LEN=%zu\n", input_len);

    printf("RAW_BYTES=");
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&ctx);
    for (size_t i = 0; i < sizeof(FrameContext); ++i) {
        printf("%02x", static_cast<unsigned>(raw[i]));
    }
    printf("\n");
    printf("STATUS=%s\n", status);
    fflush(stdout);
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <payload_string>\n", argv[0]);
        return 1;
    }
    run_frame(argv[1]);
    return 0;
}
