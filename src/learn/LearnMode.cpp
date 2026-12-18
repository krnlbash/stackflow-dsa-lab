#include "learn/Lessons.hpp"

#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include "core/Console.hpp"
#include "core/Vulnerability.hpp"

namespace stackflow {
namespace {

struct Lesson {
    std::string analogy;                  // plain-English picture of the bug
    std::string real_world;               // a famous real incident
    std::vector<std::string> diagram;     // small ASCII picture
    std::string recap;                    // the one thing to remember
};

// Lessons aligned to the catalogue order (A1..A7).
std::vector<Lesson> lessons() {
    return {
        // A1 Stack buffer overflow
        {"Think of a 16-seat minibus. A group of 24 keeps seating people in the rows\n"
         "   behind it, right over the driver. Writing past a buffer keeps writing into\n"
         "   whatever variable sits next in memory.",
         "The 1988 Morris Worm spread partly through a stack overflow in the Unix\n"
         "   'fingerd' service (it used gets() with no length limit).",
         {"   index:  0            15 16    19 20    23",
          "          +---------------+--------+--------+",
          "   bytes: |   buffer[16]  |  auth  | canary |",
          "          +---------------+--------+--------+",
          "   24 'A's:  AAAAAAAAAAAAAAAA  AAAA     AAAA   <- both guards overwritten"},
         "A write with no length check corrupts the variable next door. The fix is a\n"
         "   bounds check before every write."},

        // A2 Off-by-one
        {"Imagine 16 labelled boxes and you write your 16-letter name, then a full stop\n"
         "   in 'box 17'. That one extra character lands outside the boxes.",
         "The 2021 'Baron Samedit' sudo bug (CVE-2021-3156) grew from an off-by-one\n"
         "   into a root exploit on almost every Linux machine.",
         {"          +----------------+----+",
          "   bytes: |  buffer[16]    | ?? |  <- buffer[16] is one step too far",
          "          +----------------+----+",
          "   loop 'i <= len' writes one byte past the end."},
         "A single stray byte is still a bug. Use a strict 'i < capacity' bound and keep\n"
         "   room for the terminator."},

        // A3 Use-after-free
        {"You check out of a hotel room (free) but keep the key. Someone new checks in\n"
         "   (the memory is reused). Your old key now opens their room: you read, or\n"
         "   change, data that is no longer yours.",
         "Most browser zero-days (Chrome, Firefox) are use-after-free bugs turned into\n"
         "   remote code execution.",
         {"   t1: p -> [ Session user=1001 admin=0 ]   allocate",
          "   t2: free(p)                               room emptied, key kept",
          "   t3: q -> [ Session user=1001 admin=1 ]   attacker re-books the slot",
          "   t4: read *p  ->  sees admin=1            privilege escalation"},
         "Never use a pointer after freeing it. Let ownership (unique_ptr) decide the\n"
         "   lifetime so the pointer cannot dangle."},

        // A4 Double free
        {"Returning the same library book twice confuses the catalogue about which copies\n"
         "   exist. Freeing the same memory twice confuses the allocator's free list.",
         "Double-free bugs are a classic heap-exploitation primitive against glibc's\n"
         "   tcache, used in many CTF and real exploits.",
         {"   free(p)   -> block marked free   (ok)",
          "   free(p)   -> freed again         (free list corrupted)"},
         "Free exactly once. Null the pointer after freeing, or let RAII do it for you."},

        // A5 Integer overflow
        {"A car odometer rolls from 999999 back to 000000. Ask for a huge buffer and the\n"
         "   32-bit size counter wraps to a tiny number, so you get a tiny buffer for a\n"
         "   huge amount of data.",
         "Integer-overflow size bugs have hit Android media parsing (Stagefright) and\n"
         "   countless image/file libraries.",
         {"   count * size  =  0x20000001 * 16",
          "   true (64-bit) =  8,589,934,608 bytes",
          "   stored(32-bit)=              16 bytes   <- wrapped",
          "   malloc(16) then write 8 GB  ->  heap overflow"},
         "Check arithmetic for overflow before you allocate; a validated-looking size can\n"
         "   still be a lie."},

        // A6 Format string
        {"A mail-merge template where the *recipient* gets to write the template. They can\n"
         "   slip in fields that read, or write, your address book.",
         "The wu-ftpd format-string bug (2000) gave remote root on many FTP servers and\n"
         "   made this a famous bug class.",
         {"   printf(input)     with input = \"%x %x %x %n\"",
          "     %x  -> leak stack words",
          "     %n  -> WRITE to an address taken off the stack"},
         "Data must never be the format string. Use printf(\"%s\", input) with a constant\n"
         "   format."},

        // A7 Return-address overwrite
        {"Overwrite the 'return address' on an envelope and the reply goes wherever the\n"
         "   attacker wrote. Overwrite the saved return address on the stack and the CPU\n"
         "   jumps to attacker code when the function returns.",
         "Aleph One's 1996 paper 'Smashing the Stack for Fun and Profit' is the origin of\n"
         "   modern exploitation; this is the bug it describes.",
         {"          +------------+------+--------+-------------+",
          "   stack: | buffer[16] | auth | canary | saved_ret   |",
          "          +------------+------+--------+-------------+",
          "   32 'A's reach saved_ret:  0x4141414141414141  (hijacked)"},
         "A canary between the buffer and the saved return address is checked before\n"
         "   return; NX + ASLR + PIE make the hijack far harder."},
    };
}

std::string read_line() {
    std::string s;
    std::getline(std::cin, s);
    return s;
}

void pause_here() {
    std::cout << "\n   (press Enter to continue) ";
    if (!std::cin.good()) return;
    read_line();
}

void print_result(const char* tag, const AttackResult& r) {
    const char* vc = r.breached ? ansi::red() : ansi::green();
    std::cout << "    " << ansi::bold() << tag << ansi::reset() << "  -> "
              << vc << r.verdict << ansi::reset() << "\n";
    for (const auto& l : r.log) std::cout << "      " << l << "\n";
    for (const auto& h : r.hexdump)
        std::cout << "        " << ansi::grey() << "| " << h << ansi::reset() << "\n";
}

void show_lesson(Vulnerability& v, const Lesson& ls) {
    VulnInfo in = v.info();
    std::cout << "\n" << ansi::cyan()
              << "================================================================" << ansi::reset() << "\n";
    std::cout << " " << ansi::bold() << ansi::cyan() << "LESSON " << in.id << ": " << in.name
              << ansi::reset() << "   (" << in.cwe << ")\n";
    std::cout << ansi::cyan()
              << "================================================================" << ansi::reset() << "\n";

    std::cout << "\n WHAT IT IS\n   " << ls.analogy << "\n";
    pause_here();

    std::cout << "\n IN THE REAL WORLD\n   " << ls.real_world << "\n";
    pause_here();

    std::cout << "\n WHAT IT LOOKS LIKE IN MEMORY\n";
    for (const auto& d : ls.diagram) std::cout << d << "\n";
    pause_here();

    std::cout << "\n SEE IT HAPPEN (the vulnerable version)\n";
    print_result("VULNERABLE", v.run_vulnerable());
    pause_here();

    std::cout << "\n THE ONE FIX (the hardened version)\n";
    print_result("HARDENED  ", v.run_hardened());
    std::cout << "    fix: " << v.mitigation() << "\n";
    pause_here();

    std::cout << "\n REMEMBER THIS\n   " << ls.recap << "\n";
    pause_here();
}

}  // namespace

void run_learn_mode() {
    auto cat = make_attack_catalogue();
    auto les = lessons();
    // Drop the leftover newline from the menu's `>> choice` read.
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    section_header("LEARN MODE");
    std::cout << "  Short, guided lessons. Pick one, read at your own pace.\n";

    while (std::cin.good()) {
        std::cout << "\n  Choose a lesson:\n";
        for (std::size_t i = 0; i < cat.size(); ++i) {
            VulnInfo in = cat[i]->info();
            std::cout << "    [" << (i + 1) << "] " << in.name << "  (" << in.cwe << ")\n";
        }
        std::cout << "    [0] Back to main menu\n";
        std::cout << "  lesson> ";

        std::string line = read_line();
        if (line.empty() && std::cin.eof()) return;
        int pick = -1;
        try { pick = std::stoi(line); } catch (...) { pick = -1; }

        if (pick == 0) return;
        if (pick >= 1 && pick <= static_cast<int>(cat.size())) {
            show_lesson(*cat[pick - 1], les[pick - 1]);
        } else {
            std::cout << "  pick a number from the list.\n";
        }
    }
}

}  // namespace stackflow
