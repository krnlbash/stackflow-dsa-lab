#pragma once

#include <cstdio>
#include <iostream>
#include <string>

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
