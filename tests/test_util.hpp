#pragma once

#include <cstdio>

// Minimal header-only test harness. Inline counters (C++17) are shared across
// every translation unit that includes this header, so one binary can gather
// results from several test files.
namespace tst {
inline int g_pass = 0;
inline int g_fail = 0;

inline void section(const char* name) { std::printf("\n== %s ==\n", name); }
}  // namespace tst

#define CHECK(cond, msg)                               \
    do {                                               \
        if (cond) {                                    \
            ++tst::g_pass;                             \
        } else {                                       \
            ++tst::g_fail;                             \
            std::printf("  [FAIL] %s\n", (msg));       \
        }                                              \
    } while (0)
