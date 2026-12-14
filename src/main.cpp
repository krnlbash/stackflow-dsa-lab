#include "common.hpp"
#include "core/Harness.hpp"
#include "core/Visualizer.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/CallTree.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/FixedArray.hpp"
#include "dsa/SnapshotList.hpp"

#include <cctype>
#include <iostream>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace std;
using namespace stackflow;

namespace {

// Holds one instance of every data structure the lab uses, so that menu
// options can share the same state (e.g. snapshots recorded in the overflow
// demo can be browsed later).
struct LabState {
    FixedArray<char, 16> validator_buf;
    CallStack call_stack;
    SnapshotList snapshots;
    ExecQueue<TestPayload> payload_queue;
    CallTree call_tree;
    int next_test_id = 1;
};

// Finds a target binary in ./bin/ (normal build) or the current directory.
string resolve_bin(const string& name) {
    const string from_root = "./bin/" + name;
    if (::access(from_root.c_str(), X_OK) == 0) {
        return from_root;
    }
    const string from_bin = "./" + name;
    if (::access(from_bin.c_str(), X_OK) == 0) {
        return from_bin;
    }
    return from_root;
}

// Reads one line from stdin and trims surrounding whitespace.
string read_line_trimmed() {
    string line;
    if (!getline(cin, line)) {
        return "";
    }
    while (!line.empty() && isspace(static_cast<unsigned char>(line.back()))) {
        line.pop_back();
    }
    size_t start = 0;
    while (start < line.size() && isspace(static_cast<unsigned char>(line[start]))) {
        ++start;
    }
    return line.substr(start);
}

// Gathers live operation counters from every data structure for the telemetry table.
DsaTelemetryStats collect_stats(const LabState& state) {
    DsaTelemetryStats stats;
    stats.fixed_array_bounds_checks = state.validator_buf.bounds_checks();
    stats.fixed_array_writes = state.validator_buf.writes_performed();
    stats.call_stack_pushes = state.call_stack.push_count();
    stats.call_stack_pops = state.call_stack.pop_count();
    stats.call_stack_depth = state.call_stack.size();
    stats.snapshot_count = state.snapshots.size();
    stats.snapshot_traversals = state.snapshots.traversal_ops();
    stats.payload_enqueued = state.payload_queue.total_enqueued();
    stats.payload_dequeued = state.payload_queue.total_dequeued();
    stats.call_tree_nodes = state.call_tree.node_count();
    stats.call_tree_dfs_visits = state.call_tree.dfs_visits();
    return stats;
}

// The main security demo: feed a series of increasingly long inputs to the
// vulnerable program and the protected program, and compare what happens.
void run_overflow_demo(LabState& state) {
    cout << "\n>>> BUFFER OVERFLOW & STACK-PROTECTOR COMPARISON (vuln_stack vs fixed_stack)\n";

    // Model the call path of the vulnerable program using the CallStack (LIFO)
    // and the CallTree (N-ary graph). This is just an illustration of which
    // functions are active when the overflow happens -- no exploit is performed.
    state.call_stack.clear();
    StackFrame main_frame{"main", 0x7fffffffe140, 0x7fffffffe180, 0x401000, 0};
    StackFrame run_frame{"run_frame", 0x7fffffffe100, 0x7fffffffe140, 0x401050, 16};
    state.call_stack.push_frame(main_frame);
    state.call_stack.push_frame(run_frame);

    CallNode* root = state.call_tree.set_root("main", 0x401000, "program entry");
    CallNode* rf = state.call_tree.add_call(root, "run_frame", 0x401050, "char buffer[16]");
    state.call_tree.add_call(rf, "strcpy", 0x401090, "unchecked copy into buffer");
    state.call_tree.add_call(rf, "print_telemetry", 0x4010d0, "emit KEY=VALUE lines");

    cout << "\n  Call path of the vulnerable program (modelled with CallStack + CallTree):";
    Visualizer::render_call_stack(state.call_stack);
    Visualizer::render_call_tree(state.call_tree);

    // Queue the escalating test inputs in FIFO order.
    const vector<pair<string, string>> cases = {
        {"Benign 9B input", "HELLO_DSA"},
        {"Boundary 15B input (15 chars + NUL)", string(15, 'B')},
        {"20B overflow (auth_flag overwrite)", string(20, 'A')},
        {"24B overflow (auth_flag + canary)", string(24, 'A')},
        {"72B smash (return address -> SIGSEGV)", string(72, 'A')},
    };

    for (size_t i = 0; i < cases.size(); ++i) {
        TestPayload p;
        p.id = state.next_test_id++;
        p.label = cases[i].first;
        p.data = cases[i].second;
        p.is_hex_mode = false;
        state.payload_queue.enqueue(p);
    }

    const string vuln_bin = resolve_bin("vuln_stack");
    const string fixed_bin = resolve_bin("fixed_stack");

    TestPayload current_payload;
    while (state.payload_queue.dequeue(current_payload)) {
        cout << "\n--------------------------------------------------------------------------------\n";
        cout << "[Payload #" << current_payload.id << "] " << current_payload.label
             << " (" << current_payload.data.size() << " bytes)\n";

        // Pre-check the input with FixedArray<char, 16> to show O(1) bounds checking.
        bool local_ok = true;
        for (size_t j = 0; j <= current_payload.data.size(); ++j) {
            const char ch =
                (j < current_payload.data.size()) ? current_payload.data[j] : '\0';
            if (!state.validator_buf.write_checked(j, ch)) {
                local_ok = false;
                break;
            }
        }
        cout << "  FixedArray<char, 16> pre-check: "
             << (local_ok ? "ALLOWED" : "REJECTED (index >= 16)")
             << " | cumulative bounds_checks=" << state.validator_buf.bounds_checks()
             << "\n";

        FrameSnapshot vuln_snap =
            Harness::execute_stack_test(vuln_bin, "vuln_stack", current_payload);
        state.snapshots.append(vuln_snap);
        Visualizer::render_frame_snapshot(vuln_snap);

        FrameSnapshot fixed_snap =
            Harness::execute_stack_test(fixed_bin, "fixed_stack", current_payload);
        state.snapshots.append(fixed_snap);
        Visualizer::render_frame_snapshot(fixed_snap);
    }
}

// Interactive browser over recorded snapshots, driven by the doubly-linked list cursor.
void run_snapshot_browser(LabState& state) {
    if (state.snapshots.empty()) {
        cout << "\n  SnapshotList is currently empty. Run the overflow demo (Option 1 or 2) first.\n";
        return;
    }

    state.snapshots.reset_cursor();
    while (true) {
        const FrameSnapshot* cur = state.snapshots.current();
        if (cur != nullptr) {
            cout << "\n  [Snapshot Cursor: " << state.snapshots.cursor_index()
                 << " / " << state.snapshots.size() << "]";
            Visualizer::render_frame_snapshot(*cur);
        }

        cout << "\n  Browser Controls: [n] Next | [p] Prev | [f] First Corruption | [r] Reset | [q] Back\n"
             << "  Command> ";
        const string cmd = read_line_trimmed();
        if (cmd.empty() || cmd == "q" || cmd == "Q") {
            break;
        }
        if (cmd == "n" || cmd == "N") {
            if (!state.snapshots.step_forward()) {
                cout << "  (Already at newest snapshot)\n";
            }
        } else if (cmd == "p" || cmd == "P") {
            if (!state.snapshots.step_backward()) {
                cout << "  (Already at oldest snapshot)\n";
            }
        } else if (cmd == "f" || cmd == "F") {
            if (state.snapshots.find_first_corruption() == nullptr) {
                cout << "  (No corrupted snapshots found in list)\n";
            } else {
                cout << "  (Jumped to first corrupted frame)\n";
            }
        } else if (cmd == "r" || cmd == "R") {
            state.snapshots.reset_cursor();
        } else {
            cout << "  Unknown browser command.\n";
        }
    }
}

void print_menu() {
    cout << "\n==================== MAIN MENU ====================\n"
         << "  [1] Run Full Demo (Buffer Overflow + Telemetry for all 5 structures)\n"
         << "  [2] Buffer Overflow & Stack-Protector Comparison (vuln_stack vs fixed_stack)\n"
         << "  [3] Snapshot History Browser (Doubly-Linked List cursor)\n"
         << "  [4] Pure Data-Structure Walkthrough (all 5 structures, no child processes)\n"
         << "  [5] View Data-Structure Operations Telemetry Table\n"
         << "  [0] Exit\n"
         << "Select option> ";
}

}  // namespace

int main() {
    LabState state;
    Visualizer::print_banner();

    while (true) {
        print_menu();
        if (!cin.good()) {
            break;
        }
        const string choice = read_line_trimmed();
        if (choice.empty() && cin.eof()) {
            break;
        }

        if (choice == "0") {
            cout << "Exiting StackFlow DSA Lab.\n";
            break;
        } else if (choice == "1") {
            run_overflow_demo(state);
            Visualizer::render_dsa_telemetry(collect_stats(state));
        } else if (choice == "2") {
            run_overflow_demo(state);
        } else if (choice == "3") {
            run_snapshot_browser(state);
        } else if (choice == "4") {
            Visualizer::run_pure_dsa_walkthrough();
        } else if (choice == "5") {
            Visualizer::render_dsa_telemetry(collect_stats(state));
        } else {
            cout << "Invalid option. Enter 0-5.\n";
        }
    }

    return 0;
}
