#pragma once

#include <cstddef>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <io.h>
#define SF_ISATTY _isatty
#define SF_FILENO _fileno
#else
#include <unistd.h>
#define SF_ISATTY isatty
#define SF_FILENO fileno
#endif

namespace stackflow {

// ANSI colour is enabled only when stdout is a real terminal, so piped output
// (CI, unit tests, `| tee`) stays clean plain text.
inline bool color_on() {
    static const bool v = SF_ISATTY(SF_FILENO(stdout)) != 0;
    return v;
}

namespace ansi {
inline const char* reset()  { return color_on() ? "\033[0m"  : ""; }
inline const char* bold()   { return color_on() ? "\033[1m"  : ""; }
inline const char* dim()    { return color_on() ? "\033[2m"  : ""; }
inline const char* red()    { return color_on() ? "\033[91m" : ""; }
inline const char* green()  { return color_on() ? "\033[92m" : ""; }
inline const char* yellow() { return color_on() ? "\033[93m" : ""; }
inline const char* blue()   { return color_on() ? "\033[94m" : ""; }
inline const char* cyan()   { return color_on() ? "\033[96m" : ""; }
inline const char* grey()   { return color_on() ? "\033[90m" : ""; }
}  // namespace ansi

// A bold cyan section header: ==== TITLE ====
inline void section_header(const std::string& title) {
    std::cout << "\n" << ansi::bold() << ansi::cyan()
              << "==================== " << title << " ===================="
              << ansi::reset() << "\n";
}

// ----- box-drawing table helpers -----

inline std::string pad_cell(const std::string& s, int w) {
    std::string r = s;
    if (static_cast<int>(r.size()) < w) r += std::string(w - static_cast<int>(r.size()), ' ');
    return r;
}

inline std::string repeat_u(const char* u, int n) {
    std::string r;
    for (int i = 0; i < n; ++i) r += u;
    return r;
}

// A horizontal rule: left + (dashes + joiner) per column + right.
inline void box_rule(const std::vector<int>& w, const char* left, const char* mid, const char* right) {
    std::string line = left;
    for (std::size_t i = 0; i < w.size(); ++i) {
        line += repeat_u("\u2500", w[i] + 2);
        line += (i + 1 < w.size()) ? mid : right;
    }
    std::cout << ansi::grey() << line << ansi::reset() << "\n";
}

// A data row. colors[i] (may be nullptr) tints the i-th cell's text only.
inline void box_row(const std::vector<std::string>& cells, const std::vector<int>& w,
                    const std::vector<const char*>& colors) {
    for (std::size_t i = 0; i < cells.size(); ++i) {
        std::cout << ansi::grey() << "\u2502" << ansi::reset() << " ";
        const char* c = (i < colors.size() && colors[i]) ? colors[i] : "";
        const char* rc = (i < colors.size() && colors[i]) ? ansi::reset() : "";
        std::cout << c << pad_cell(cells[i], w[i]) << rc << " ";
    }
    std::cout << ansi::grey() << "\u2502" << ansi::reset() << "\n";
}

inline void box_top(const std::vector<int>& w)    { box_rule(w, "\u250C", "\u252C", "\u2510"); }
inline void box_mid(const std::vector<int>& w)    { box_rule(w, "\u251C", "\u253C", "\u2524"); }
inline void box_bottom(const std::vector<int>& w) { box_rule(w, "\u2514", "\u2534", "\u2518"); }

// The big start-up banner (figlet 'big' font, ASCII only).
inline void print_banner() {
    static const char* art =
        R"(  _____ _______       _____ _  ________ _      ______          __
 / ____|__   __|/\   / ____| |/ /  ____| |    / __ \ \        / /
| (___    | |  /  \ | |    | ' /| |__  | |   | |  | \ \  /\  / /
 \___ \   | | / /\ \| |    |  < |  __| | |   | |  | |\ \/  \/ /
 ____) |  | |/ ____ \ |____| . \| |    | |___| |__| | \  /\  /
|_____/   |_/_/    \_\_____|_|\_\_|    |______\____/   \/  \/    )";

    std::cout << "\n" << ansi::bold() << ansi::cyan() << art << ansi::reset() << "\n";
    std::cout << ansi::dim()
              << "        S E C U R I T Y   L A B   .   memory-safety from scratch"
              << ansi::reset() << "\n";
    std::cout << ansi::grey()
              << "   7 attack classes  .  vulnerable vs hardened  .  5 data structures  .  ASan-verified"
              << ansi::reset() << "\n";
}

}  // namespace stackflow
