#include "learn/Lessons.hpp"

#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "core/Console.hpp"

namespace stackflow {

std::vector<ChallengeItem> challenge_items() {
    return {
        {"char buf[16];\n"
         "strcpy(buf, user_input);   // user_input length is unknown",
         true, "CWE-121",
         "strcpy copies until a NUL with no length limit, so a long input overflows buf."},

        {"char buf[16];\n"
         "strncpy(buf, user_input, sizeof(buf) - 1);\n"
         "buf[15] = '\\0';",
         false, "",
         "The copy is bounded to 15 bytes and the string is terminated: safe."},

        {"char *p = malloc(32);\n"
         "free(p);\n"
         "printf(\"%s\", p);          // p used after free",
         true, "CWE-416",
         "p is read after being freed: a use-after-free. The slot may now hold other data."},

        {"uint32_t n = count * size;  // count and size are attacker-controlled\n"
         "char *b = malloc(n);\n"
         "read_bytes(b, count, size);",
         true, "CWE-190",
         "count * size can overflow uint32_t, so malloc gets a tiny size for a large write."},

        {"printf(user_input);         // user_input comes from the network",
         true, "CWE-134",
         "User input is the format string; %x/%n specifiers would leak or write memory."},

        {"for (int i = 0; i <= len; i++)\n"
         "    buf[i] = src[i];        // buf has exactly len slots",
         true, "CWE-193",
         "i <= len writes buf[len], one element past the end: an off-by-one."},

        {"free(p);\n"
         "p = NULL;\n"
         "free(p);                    // free(NULL)",
         false, "",
         "free(NULL) is defined as a no-op, and p was nulled after the first free: safe."},

        {"std::vector<int> v = {1, 2, 3};\n"
         "int x = v.at(5);            // bounds-checked access",
         false, "",
         "std::vector::at throws std::out_of_range instead of reading out of bounds: safe."},
    };
}

void run_challenge_mode() {
    auto items = challenge_items();
    // Drop the leftover newline from the menu's `>> choice` read.
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    section_header("SPOT THE BUG");
    std::cout << "  For each snippet, is it VULNERABLE or SAFE?\n";
    std::cout << "  Type 'v' or 's' (or 'q' to quit).\n";

    int score = 0, asked = 0;
    for (std::size_t i = 0; i < items.size(); ++i) {
        const ChallengeItem& it = items[i];
        std::cout << "\n---------------------------------------------\n";
        std::cout << " Q" << (i + 1) << " of " << items.size() << "\n\n";
        std::cout << "   " ;
        for (char c : it.snippet) { std::cout << c; if (c == '\n') std::cout << "   "; }
        std::cout << "\n\n vulnerable or safe? [v/s/q] ";

        std::string line;
        if (!std::getline(std::cin, line)) break;
        char ans = line.empty() ? '?' : line[0];
        if (ans == 'q' || ans == 'Q') break;
        if (ans != 'v' && ans != 'V' && ans != 's' && ans != 'S') {
            std::cout << "   (skipped: answer v or s)\n";
            continue;
        }

        ++asked;
        bool said_vuln = (ans == 'v' || ans == 'V');
        bool correct = (said_vuln == it.vulnerable);
        if (correct) {
            ++score;
            std::cout << "   " << ansi::green() << ansi::bold() << "CORRECT." << ansi::reset() << " ";
        } else {
            std::cout << "   " << ansi::red() << ansi::bold() << "NOT QUITE." << ansi::reset() << " ";
        }
        const char* vc = it.vulnerable ? ansi::red() : ansi::green();
        std::cout << "This code is " << vc << (it.vulnerable ? "VULNERABLE" : "SAFE") << ansi::reset();
        if (it.vulnerable) std::cout << " (" << it.cwe << ")";
        std::cout << ".\n   " << it.explanation << "\n";
    }

    std::cout << "\n=============================================\n";
    std::cout << " SCORE: " << score << " / " << asked << " answered";
    if (asked > 0) {
        int pct = (score * 100) / asked;
        std::cout << "  (" << pct << "%)";
        const char* grade = pct >= 85 ? "sharp eye for bugs"
                          : pct >= 60 ? "solid, keep practising"
                          : "review Learn Mode, then try again";
        std::cout << " - " << grade;
    }
    std::cout << "\n";
}

}  // namespace stackflow
