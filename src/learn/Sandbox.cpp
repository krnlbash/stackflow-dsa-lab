#include "learn/Lessons.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "core/Console.hpp"
#include "core/Memory.hpp"
#include "core/Telemetry.hpp"
#include "dsa/FixedArray.hpp"

namespace stackflow {

// Field offsets inside GuardedFrame<16>: buffer 0..15, auth_flag 16..19,
// canary 20..23, saved_ret 24..31.
const char* sandbox_verdict(std::size_t n) {
    if (n > 24) return "RETURN_HIJACKED";
    if (n > 20) return "CANARY_SMASHED";
    if (n > 16) return "AUTH_BYPASSED";
    return "INTACT";
}

namespace {

constexpr std::uint8_t kFill = 0x41;  // 'A'

std::string status_cell(bool hit, const char* intact_word) {
    return hit ? std::string(ansi::red()) + "OVERWRITTEN" + ansi::reset()
               : std::string(ansi::green()) + intact_word + ansi::reset();
}

// A live memory bar for the 32-byte frame (buffer 0..15, auth 16..19,
// canary 20..23, saved_ret 24..31), two cells per byte. Written bytes are
// solid blocks (blue inside the buffer, red once they spill into a neighbour);
// untouched bytes are light blocks. The red front marches right as n grows.
void print_memory_bar(std::size_t n) {
    const std::string indent = "   ";
    std::cout << indent << ansi::grey() << "[" << ansi::reset();
    for (std::size_t i = 0; i < 32; ++i) {
        if (i == 16 || i == 20 || i == 24)
            std::cout << ansi::grey() << "\u2502" << ansi::reset();
        const bool written = i < n;
        const char* col = !written ? ansi::grey() : (i < 16 ? ansi::blue() : ansi::red());
        const char* glyph = written ? "\u2588\u2588" : "\u2591\u2591";
        std::cout << col << glyph << ansi::reset();
    }
    std::cout << ansi::grey() << "]" << ansi::reset() << "\n";

    std::string lab(74, ' ');
    auto put = [&](std::size_t col, const std::string& s) {
        for (std::size_t i = 0; i < s.size() && col + i < lab.size(); ++i) lab[col + i] = s[i];
    };
    const std::size_t base = indent.size() + 1;
    put(base, "buffer[0..15]");
    put(base + 33, "auth");
    put(base + 42, "canary");
    put(base + 51, "saved_ret");
    while (!lab.empty() && lab.back() == ' ') lab.pop_back();
    std::cout << ansi::grey() << lab << ansi::reset() << "\n";

    std::cout << indent << ansi::blue() << "\u2588\u2588" << ansi::reset() << " written in buffer    "
              << ansi::red() << "\u2588\u2588" << ansi::reset() << " overflow    "
              << ansi::grey() << "\u2591\u2591" << " untouched" << ansi::reset() << "\n";
}

void show_one(std::size_t n) {
    GuardedFrame<16> frame;
    const std::size_t capped = n > frame.frame_size() ? frame.frame_size() : n;
    std::vector<std::uint8_t> payload(capped, kFill);
    frame.unchecked_copy(payload.data(), payload.size());

    const std::size_t used = n < 16 ? n : 16;
    std::cout << "\n   You wrote " << n << " bytes of 0x41 ('A') into a 16-byte buffer.\n\n";
    print_memory_bar(n);
    std::cout << "\n   region              bytes            status\n";
    std::cout << "   ------------------  ---------------  --------------------------\n";

    std::cout << "   buffer[0..15]       " ;
    std::cout << "(" << used << "/16 used)   ";
    std::cout << "    " << (n > 16 ? "FULL + overflowing" : "within bounds") << "\n";

    std::cout << "   auth_flag [16..19]  "
              << hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.auth_flag), 4) << "      "
              << status_cell(n > 16, "intact (0x00000000)") << "\n";

    std::cout << "   canary    [20..23]  "
              << hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.canary), 4) << "      "
              << status_cell(n > 20, "intact (0xcafebabe)") << "\n";

    std::cout << "   saved_ret [24..31]  "
              << hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.saved_ret), 8) << "  "
              << status_cell(n > 24, "intact (legit code)") << "\n";

    std::string verdict = sandbox_verdict(n);
    const char* vc = (verdict == "INTACT") ? ansi::green() : ansi::red();
    std::cout << "\n   unchecked copy  -> " << ansi::bold() << vc << verdict << ansi::reset() << "\n";

    // What the hardened FixedArray would do with the same length.
    FixedArray<std::uint8_t, 16> safe;
    std::size_t accepted = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (safe.write_checked(i, kFill)) ++accepted; else break;
    }
    Telemetry::instance().bounds_checks += safe.bounds_checks();
    std::cout << "   hardened copy   -> " << ansi::green() << "BLOCKED" << ansi::reset()
              << "  (accepted " << accepted
              << " bytes, rejected the rest; neighbours untouched)\n";
}

std::string read_line() {
    std::string s;
    std::getline(std::cin, s);
    return s;
}

}  // namespace

void run_sandbox_mode() {
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');  // clear leftover newline
    section_header("MEMORY SANDBOX");
    std::cout << "  A 16-byte buffer sits next to: auth_flag, a canary, and the\n";
    std::cout << "  saved return address. Choose how many bytes to write and see\n";
    std::cout << "  exactly what an unchecked copy corrupts.\n";
    std::cout << "\n  Try 16 (safe), 20 (auth), 24 (canary), 28 (return address).\n";

    while (std::cin.good()) {
        std::cout << "\n  write length in bytes (0-40, q to quit)> ";
        std::string line = read_line();
        if (line.empty() && std::cin.eof()) return;
        if (!line.empty() && (line[0] == 'q' || line[0] == 'Q')) return;

        long n = -1;
        try { n = std::stol(line); } catch (...) { n = -1; }
        if (n < 0 || n > 40) {
            std::cout << "  enter a number from 0 to 40 (or q).\n";
            continue;
        }
        show_one(static_cast<std::size_t>(n));
    }
}

}  // namespace stackflow
