#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <vector>

using namespace std;

// Aligns RSP to 16 bytes on entry so glibc printf SSE instructions do not fault after RET hijack.
extern "C" __attribute__((force_align_arg_pointer)) void privileged_target() {
    printf("EVENT=HIJACKED_TO_PRIVILEGED_TARGET\n");
    fflush(stdout);
    _exit(0);
}

namespace {

unsigned long long to_addr(const void* ptr) {
    return static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(ptr));
}

unsigned long long to_ull(uintptr_t val) {
    return static_cast<unsigned long long>(val);
}

template <typename FuncPtr>
unsigned long long fn_to_addr(FuncPtr fn) {
    return static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(fn));
}

int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    const char lower = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    if (lower >= 'a' && lower <= 'f') {
        return 10 + (lower - 'a');
    }
    return -1;
}

bool decode_hex(const char* hex_str, vector<uint8_t>& out) {
    const size_t len = strlen(hex_str);
    if (len == 0 || (len % 2) != 0) {
        return false;
    }
    out.clear();
    out.reserve(len / 2);
    for (size_t i = 0; i < len; i += 2) {
        const int hi = hex_nibble(hex_str[i]);
        const int lo = hex_nibble(hex_str[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

}  // namespace

int main(int argc, char* argv[]);

__attribute__((noinline)) void process_packet(const uint8_t* payload_data,
                                              size_t payload_len,
                                              bool probe_only) {
    char packet_buf[32];
    memset(packet_buf, 0, sizeof(packet_buf));

    // Read RBP via compiler builtin to locate saved RIP at [RBP + sizeof(void*)].
    const uintptr_t rbp_addr = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    const uintptr_t buf_addr = reinterpret_cast<uintptr_t>(packet_buf);
    const uintptr_t saved_rip_slot = rbp_addr + sizeof(void*);
    const uintptr_t orig_rip = *reinterpret_cast<const uintptr_t*>(saved_rip_slot);
    const size_t rip_offset = static_cast<size_t>(saved_rip_slot - buf_addr);

    if (probe_only) {
        printf("MAIN_ADDR=0x%llx\n", fn_to_addr(&main));
        printf("PROC_ADDR=0x%llx\n", fn_to_addr(&process_packet));
        printf("FRAME_RBP=0x%llx\n", to_ull(rbp_addr));
        printf("BUF_ADDR=0x%llx\n", to_addr(packet_buf));
        printf("ORIG_RIP=0x%llx\n", to_ull(orig_rip));
        printf("TARGET_ADDR=0x%llx\n", fn_to_addr(&privileged_target));
        printf("RIP_OFFSET=%zu\n", rip_offset);
        printf("EVENT=PROBE_COMPLETE\n");
        fflush(stdout);
        return;
    }

    printf("BUF_ADDR=0x%llx\n", to_addr(packet_buf));
    printf("ORIG_RIP=0x%llx\n", to_ull(orig_rip));
    printf("RIP_OFFSET=%zu\n", rip_offset);
    printf("INPUT_LEN=%zu\n", payload_len);
    printf("EVENT=EXECUTING_MEMCPY\n");
    fflush(stdout);

    if (payload_data != nullptr && payload_len > 0) {
        // Intentional unchecked memcpy: overwrites saved RBP and saved RIP before epilogue RET.
        memcpy(packet_buf, payload_data, payload_len);
        asm volatile("" : : "r"(packet_buf) : "memory");
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s --probe | [--hex] <hex_payload>\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "--probe") == 0) {
        process_packet(nullptr, 0, true);
        return 0;
    }

    const char* hex_arg = nullptr;
    if (strcmp(argv[1], "--hex") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Missing hex payload after --hex\n");
            return 1;
        }
        hex_arg = argv[2];
    } else {
        hex_arg = argv[1];
    }

    vector<uint8_t> payload_bytes;
    if (!decode_hex(hex_arg, payload_bytes)) {
        fprintf(stderr, "Invalid hex payload\n");
        return 1;
    }

    process_packet(payload_bytes.data(), payload_bytes.size(), false);
    printf("EVENT=RETURNED_NORMALLY\n");
    fflush(stdout);
    return 0;
}
