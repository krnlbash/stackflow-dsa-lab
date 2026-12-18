// StackFlow Security Lab - interactive driver.
//
// A from-scratch memory-safety teaching lab: seven classic vulnerability
// classes, each with a deliberately vulnerable and a hardened implementation,
// built on five hand-written data structures (FixedArray, CallStack,
// SnapshotList, ExecQueue, AttackTree).
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "common.hpp"
#include "core/Console.hpp"
#include "core/Telemetry.hpp"
#include "core/Vulnerability.hpp"
#include "dsa/AttackTree.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/FixedArray.hpp"
#include "dsa/SnapshotList.hpp"
#include "learn/Lessons.hpp"

using namespace stackflow;

namespace {

const char* kLine =
    "--------------------------------------------------------------------------------";

void banner() { print_banner(); }

void print_result(const char* tag, const AttackResult& r) {
    const char* vc = r.breached ? ansi::red() : ansi::green();
    std::cout << "    " << ansi::bold() << tag << ansi::reset() << "  -> "
              << vc << r.verdict << ansi::reset() << "\n";
    for (const auto& l : r.log) std::cout << "      " << l << "\n";
    for (const auto& h : r.hexdump)
        std::cout << "        " << ansi::grey() << "| " << h << ansi::reset() << "\n";
}

// Colour a severity label by its level.
const char* severity_color(Severity s) {
    if (s == Severity::Critical) return ansi::red();
    if (s == Severity::High) return ansi::yellow();
    return ansi::reset();
}

// Runs one scenario once and returns {attack succeeded on vuln, attack blocked on hardened}.
std::pair<bool, bool> run_one(Vulnerability& v) {
    const VulnInfo in = v.info();
    std::cout << "\n" << ansi::bold() << ansi::cyan() << "[" << in.id << "] " << in.name
              << ansi::reset() << "   (" << in.cwe << ", "
              << severity_color(in.severity) << severity_name(in.severity)
              << ansi::reset() << ")\n";
    std::cout << "    category : " << category_name(in.category) << "\n";
    std::cout << "    structure: " << in.structure << "\n";
    std::cout << "    " << in.summary << "\n";

    AttackResult vuln = v.run_vulnerable();
    AttackResult safe = v.run_hardened();
    ++Telemetry::instance().scenarios_run;

    print_result("VULNERABLE", vuln);
    print_result("HARDENED  ", safe);
    std::cout << "    mitigation: " << v.mitigation() << "\n";
    return {vuln.breached, !safe.breached};
}

void show_catalogue(const std::vector<std::unique_ptr<Vulnerability>>& cat) {
    section_header("ATTACK CATALOGUE");
    const std::vector<int> w = {2, 7, 8, 45};
    box_top(w);
    box_row({"ID", "CWE", "Severity", "Weakness"}, w,
            {ansi::bold(), ansi::bold(), ansi::bold(), ansi::bold()});
    box_mid(w);
    for (const auto& v : cat) {
        VulnInfo in = v->info();
        box_row({in.id, in.cwe, severity_name(in.severity), in.name}, w,
                {ansi::bold(), nullptr, severity_color(in.severity), nullptr});
    }
    box_bottom(w);
}

void run_all(const std::vector<std::unique_ptr<Vulnerability>>& cat) {
    section_header("RUNNING ALL SCENARIOS");
    int breached = 0, blocked = 0;
    for (const auto& v : cat) {
        std::pair<bool, bool> res = run_one(*v);
        if (res.first) ++breached;
        if (res.second) ++blocked;
    }
    std::cout << "\n" << kLine << "\n";
    std::cout << "SUMMARY: " << cat.size() << " weakness classes\n";
    std::cout << "  vulnerable build: " << breached << "/" << cat.size()
              << " attacks succeeded (as expected)\n";
    std::cout << "  hardened build  : " << blocked << "/" << cat.size()
              << " attacks blocked (as expected)\n";
    std::cout << kLine << "\n";
}

void run_single(const std::vector<std::unique_ptr<Vulnerability>>& cat) {
    std::cout << "\nEnter scenario number (1-" << cat.size() << "): ";
    std::size_t pick = 0;
    if (!(std::cin >> pick) || pick < 1 || pick > cat.size()) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        std::cout << "  invalid selection.\n";
        return;
    }
    run_one(*cat[pick - 1]);
}

void dsa_walkthrough() {
    section_header("DATA STRUCTURE WALKTHROUGH");

    // 1) FixedArray - O(1) bounds-checked write.
    FixedArray<int, 8> arr;
    arr.write_checked(0, 10);
    arr.write_checked(3, 40);
    bool rej = !arr.write_checked(99, 7);
    std::cout << "\n1) FixedArray<int,8>  (contiguous, O(1) indexed access)\n";
    std::cout << "   wrote index 0 and 3; index 99 rejected = " << (rej ? "yes" : "no")
              << "; bounds checks = " << arr.bounds_checks() << "\n";

    // 2) CallStack - LIFO O(1).
    CallStack cs;
    StackFrame f1; f1.function_name = "main";
    StackFrame f2; f2.function_name = "parse_request";
    cs.push_frame(f1); cs.push_frame(f2);
    std::cout << "2) CallStack  (linked LIFO, O(1) push/pop)\n";
    std::cout << "   depth = " << cs.size() << ", top = "
              << (cs.peek() ? cs.peek()->function_name : "-") << "\n";

    // 3) SnapshotList - doubly-linked, O(1) step.
    SnapshotList hist;
    for (int i = 1; i <= 3; ++i) {
        FrameSnapshot s; s.test_id = i; s.status = (i == 2 ? "AUTH_BYPASSED" : "INTACT");
        hist.append(s);
    }
    const FrameSnapshot* bad = hist.find_first_corruption();
    std::cout << "3) SnapshotList  (doubly-linked, O(1) step, O(n) scan)\n";
    std::cout << "   size = " << hist.size() << ", first corruption at test #"
              << (bad ? bad->test_id : 0) << "\n";

    // 4) ExecQueue - FIFO O(1).
    ExecQueue<int> q;
    q.enqueue(1); q.enqueue(2); q.enqueue(3);
    int out = 0; q.dequeue(out);
    std::cout << "4) ExecQueue<int>  (linked FIFO, O(1) enqueue/dequeue)\n";
    std::cout << "   enqueued 3, dequeued " << out << ", remaining = " << q.size() << "\n";

    // 5) AttackTree - N-ary tree.
    AttackTree tree;
    std::cout << "5) AttackTree  (N-ary tree of the attack surface)\n";
    std::cout << "   nodes = " << tree.node_count() << ", leaves = " << tree.leaf_count()
              << ", depth = " << tree.depth() << "\n";
}

void show_tree() {
    section_header("ATTACK SURFACE TREE");
    AttackTree tree;
    const char* groupcol = ansi::reset();
    bool first = true;
    for (const auto& line : tree.render()) {
        if (first) {  // root
            std::cout << "  " << ansi::bold() << ansi::cyan() << line << ansi::reset() << "\n";
            first = false;
            continue;
        }
        if (line.find("Stack memory") != std::string::npos) groupcol = ansi::blue();
        else if (line.find("Heap memory") != std::string::npos) groupcol = ansi::cyan();
        else if (line.find("Untrusted interface") != std::string::npos) groupcol = ansi::yellow();

        std::string body = line, tag;
        std::size_t br = body.find("  [");  // split off the  [CWE-xxx] tag
        if (br != std::string::npos) { tag = body.substr(br); body = body.substr(0, br); }
        std::cout << "  " << groupcol << body << ansi::reset();
        if (!tag.empty()) std::cout << ansi::grey() << tag << ansi::reset();
        std::cout << "\n";
    }
    std::cout << "\n  " << tree.node_count() << " nodes, " << tree.leaf_count()
              << " weakness classes, depth " << tree.depth() << ".\n";
}

void show_telemetry() {
    const Telemetry& t = Telemetry::instance();
    section_header("TELEMETRY");
    const std::vector<int> w = {30, 6};
    auto rj = [](unsigned long long v, int width) {
        std::string s = std::to_string(v);
        if (static_cast<int>(s.size()) < width) s = std::string(width - s.size(), ' ') + s;
        return s;
    };
    auto row = [&](const char* label, unsigned long long val) {
        box_row({label, rj(val, w[1])}, w, {nullptr, ansi::cyan()});
    };
    box_top(w);
    box_row({"metric", " count"}, w, {ansi::bold(), ansi::bold()});
    box_mid(w);
    row("scenarios run", t.scenarios_run);
    row("attacks succeeded (vuln)", t.attacks_succeeded);
    row("attacks blocked (hardened)", t.attacks_blocked);
    row("FixedArray bounds checks", t.bounds_checks);
    row("out-of-bounds writes refused", t.writes_blocked);
    row("allocations", t.allocations);
    row("frees", t.frees);
    row("use-after-free caught", t.use_after_free_caught);
    row("double free caught", t.double_free_caught);
    row("integer overflow caught", t.integer_overflows_caught);
    row("format strings rejected", t.format_strings_rejected);
    row("stack canaries tripped", t.canaries_tripped);
    box_bottom(w);
}

void menu() {
    section_header("MAIN MENU");
    std::cout << "  [1] Attack catalogue (CWE, severity, data structure)\n"
              << "  [2] Run all scenarios (vulnerable vs hardened)\n"
              << "  [3] Run a single scenario\n"
              << "  [4] Data-structure walkthrough (5 structures)\n"
              << "  [5] Attack surface tree (N-ary tree)\n"
              << "  [6] Telemetry table\n"
              << "  " << ansi::green() << "[7] Learn mode (guided lessons)" << ansi::reset() << "\n"
              << "  " << ansi::green() << "[8] Spot the bug (quiz)" << ansi::reset() << "\n"
              << "  " << ansi::green() << "[9] Memory sandbox (try your own overflow)" << ansi::reset() << "\n"
              << "  [0] Exit\n"
              << ansi::bold() << "Select option> " << ansi::reset();
}

}  // namespace

int main() {
    auto catalogue = make_attack_catalogue();
    banner();

    int choice = -1;
    while (true) {
        menu();
        if (!(std::cin >> choice)) break;  // EOF or bad input ends the session
        switch (choice) {
            case 1: show_catalogue(catalogue); break;
            case 2: run_all(catalogue); break;
            case 3: run_single(catalogue); break;
            case 4: dsa_walkthrough(); break;
            case 5: show_tree(); break;
            case 6: show_telemetry(); break;
            case 7: run_learn_mode(); break;
            case 8: run_challenge_mode(); break;
            case 9: run_sandbox_mode(); break;
            case 0: std::cout << "\nExiting StackFlow Security Lab.\n"; return 0;
            default: std::cout << "  unknown option.\n"; break;
        }
    }
    return 0;
}
