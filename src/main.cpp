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
#include <sstream>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace std;
using namespace stackflow;

namespace {

struct LabState {
    FixedArray<char, 16> validator_buf;
    CallStack call_stack;
    SnapshotList snapshots;
    ExecQueue<TestPayload> payload_queue;
    ExecQueue<InstructionEvent> trace_queue;
    CallTree call_tree;
    int next_test_id = 1;
};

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
    stats.trace_enqueued = state.trace_queue.total_enqueued();
    stats.trace_dequeued = state.trace_queue.total_dequeued();
    stats.call_tree_nodes = state.call_tree.node_count();
    stats.call_tree_dfs_visits = state.call_tree.dfs_visits();
    return stats;
}

void run_module_1(LabState& state) {
    cout << "\n>>> MODULE 1: STACK OVERFLOW & MITIGATION COMPARISON (vuln_stack vs fixed_stack)\n";

    const vector<pair<string, string>> cases = {
        {"Benign 9B input", "HELLO_DSA"},
        {"Boundary 15B input (15 chars + NUL)", string(15, 'B')},
        {"20B overflow (auth_flag overwrite)", string(20, 'A')},
        {"24B overflow (auth_flag + canary_guard)", string(24, 'A')},
        {"72B smash (saved RIP -> SIGSEGV)", string(72, 'A')},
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

        // Pre-check payload against FixedArray<char, 16> to record coordinator bounds checks.
        bool local_ok = true;
        for (size_t i = 0; i <= current_payload.data.size(); ++i) {
            const char ch = (i < current_payload.data.size()) ? current_payload.data[i] : '\0';
            if (!state.validator_buf.write_checked(i, ch)) {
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

void run_module_2(LabState& state) {
    cout << "\n>>> MODULE 2: CONTROL-FLOW HIJACKING ret2win (CallStack + ExecQueue + CallTree)\n";

    const string ret2win_bin = resolve_bin("ret2win_lab");
    const Ret2WinProbe probe = Harness::probe_ret2win(ret2win_bin);
    if (!probe.success) {
        cout << "  [ERROR] Failed to probe " << ret2win_bin
             << ". Ensure targets are built with `make all`.\n";
        return;
    }

    cout << hex
         << "  [Probe] main()            @ 0x" << probe.main_addr << "\n"
         << "  [Probe] process_packet()  @ 0x" << probe.proc_addr << "\n"
         << "  [Probe] packet_buf[0]     @ 0x" << probe.buf_addr << "\n"
         << "  [Probe] frame RBP         @ 0x" << probe.frame_rbp << "\n"
         << "  [Probe] original saved RIP= 0x" << probe.orig_rip << "\n"
         << "  [Probe] privileged_target @ 0x" << probe.target_addr << "\n"
         << dec
         << "  [Probe] offset buf->RIP   = " << probe.rip_offset << " bytes\n";

    state.call_stack.clear();
    StackFrame main_frame;
    main_frame.function_name = "main";
    main_frame.rbp_address = probe.frame_rbp + 0x30;
    main_frame.saved_rbp = probe.frame_rbp + 0x50;
    main_frame.original_rip = probe.main_addr;
    main_frame.saved_rip = probe.main_addr;
    main_frame.buffer_capacity = 0;
    state.call_stack.push_frame(main_frame);

    StackFrame proc_frame;
    proc_frame.function_name = "process_packet";
    proc_frame.rbp_address = probe.frame_rbp;
    proc_frame.saved_rbp = main_frame.rbp_address;
    proc_frame.original_rip = probe.orig_rip;
    proc_frame.saved_rip = probe.orig_rip;
    proc_frame.buffer_capacity = 32;
    state.call_stack.push_frame(proc_frame);

    cout << "\n  [Step A] Stack state BEFORE linear overflow:";
    Visualizer::render_call_stack(state.call_stack);

    const size_t exploit_len = probe.rip_offset + sizeof(uintptr_t);
    state.call_stack.apply_overflow_to_top(exploit_len, probe.rip_offset, probe.target_addr);

    cout << "\n  [Step B] Stack state AFTER " << exploit_len
         << "-byte memcpy overwrite:";
    Visualizer::render_call_stack(state.call_stack);

    const string hex_payload =
        Harness::build_ret2win_hex_payload(probe.rip_offset, probe.target_addr, 0x41U);
    const Ret2WinResult res = Harness::run_ret2win_payload(ret2win_bin, hex_payload);

    cout << "\n  [Step C] Isolated Child Execution Result:\n"
         << "    Payload bytes : " << res.input_length << "\n"
         << "    Exit code     : " << res.exit_code << "\n"
         << "    Crash signal  : " << res.crash_signal << "\n"
         << "    Hijack status : "
         << (res.hijacked ? "SUCCESS -> privileged_target() executed!"
                          : "NOT HIJACKED")
         << "\n";

    state.trace_queue.enqueue({1, "CALL", probe.proc_addr,
                               "main invokes process_packet(buf[32])", false});
    state.trace_queue.enqueue({2, "MEMCPY", probe.buf_addr,
                               "Copies " + to_string(exploit_len) +
                                   " bytes, overwriting saved RBP & saved RIP",
                               true});
    state.trace_queue.enqueue({3, "LEAVE", probe.frame_rbp,
                               "Restores corrupted RBP (0x4141414141414141)", true});
    state.trace_queue.enqueue({4, "RET", probe.target_addr,
                               res.hijacked
                                   ? "Pops hijacked RIP -> privileged_target()"
                                   : "Attempted jump to overwritten RIP",
                               true});
    state.trace_queue.enqueue({5, "SYSCALL", probe.target_addr,
                               "privileged_target emits telemetry & calls _exit(0)",
                               res.hijacked});
    Visualizer::render_instruction_trace(state.trace_queue);

    CallNode* root_node = state.call_tree.set_root("_start", probe.main_addr - 0x100, "ELF entry");
    CallNode* main_node = state.call_tree.add_call(root_node, "main", probe.main_addr, false, "normal call");
    CallNode* proc_node = state.call_tree.add_call(main_node, "process_packet", probe.proc_addr, false, "char packet_buf[32]");
    state.call_tree.add_call(proc_node, "main [resume]", probe.orig_rip, false, "expected return edge (uncorrupted)");
    state.call_tree.add_call(proc_node, "privileged_target", probe.target_addr, res.hijacked,
                             "redirected via overwritten saved RIP");

    const CallNode* found = state.call_tree.find_function("privileged_target");
    if (found != nullptr) {
        cout << "  [CallTree DFS] Located target node: " << found->func_name << "\n";
    }
    Visualizer::render_call_tree(state.call_tree);
}

void run_snapshot_browser(LabState& state) {
    if (state.snapshots.empty()) {
        cout << "\n  SnapshotList is currently empty. Run Module 1 (Option 1 or 2) first.\n";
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
         << "  [1] Run Full Automated Demo (All 5 DSA Structures + Both Exploits)\n"
         << "  [2] Module 1: Stack Overflow & Mitigation Comparison (vuln_stack vs fixed_stack)\n"
         << "  [3] Interactive Snapshot History Browser (Doubly-Linked List cursor)\n"
         << "  [4] Module 2: Control-Flow Hijacking ret2win (CallStack + ExecQueue + CallTree)\n"
         << "  [5] View Live DSA Complexity & Operations Telemetry Table\n"
         << "  [6] Pure DSA Operations & Pointer Trace (No Child Binaries)\n"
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
            run_module_1(state);
            run_module_2(state);
            Visualizer::render_dsa_telemetry(collect_stats(state));
        } else if (choice == "2") {
            run_module_1(state);
        } else if (choice == "3") {
            run_snapshot_browser(state);
        } else if (choice == "4") {
            run_module_2(state);
        } else if (choice == "5") {
            Visualizer::render_dsa_telemetry(collect_stats(state));
        } else if (choice == "6") {
            Visualizer::run_pure_dsa_walkthrough();
        } else {
            cout << "Invalid option. Enter 0-6.\n";
        }
    }

    return 0;
}
