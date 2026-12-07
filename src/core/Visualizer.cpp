#include "core/Visualizer.hpp"

#include <cctype>
#include <csignal>
#include <iomanip>
#include <iostream>
#include <sstream>

using namespace std;

namespace stackflow {

namespace {

string format_hex32(uint32_t val) {
    ostringstream oss;
    oss << "0x" << hex << setw(8) << setfill('0') << val;
    return oss.str();
}

string format_hex_ptr(uintptr_t val) {
    ostringstream oss;
    oss << "0x" << hex << val;
    return oss.str();
}

string format_chunk_bytes(const vector<uint8_t>& raw, size_t offset) {
    ostringstream oss;
    oss << hex << setfill('0');
    for (size_t i = 0; i < 4; ++i) {
        if (offset + i < raw.size()) {
            oss << setw(2) << static_cast<unsigned>(raw[offset + i]);
        } else {
            oss << "??";
        }
        if (i < 3) {
            oss << ' ';
        }
    }
    return oss.str();
}

string format_ascii_chunk(const vector<uint8_t>& raw, size_t offset) {
    string out;
    for (size_t i = 0; i < 4; ++i) {
        if (offset + i < raw.size()) {
            const unsigned char ch = raw[offset + i];
            out.push_back(isprint(ch) ? static_cast<char>(ch) : '.');
        } else {
            out.push_back(' ');
        }
    }
    return out;
}

string signal_label(int sig) {
    if (sig == 0) {
        return "None";
    }
    if (sig == SIGSEGV) {
        return "SIGSEGV (11)";
    }
    if (sig == SIGABRT) {
        return "SIGABRT (6)";
    }
    return "Signal " + to_string(sig);
}

}  // namespace

void Visualizer::print_banner() {
    cout << "\n"
         << "+------------------------------------------------------------------------------+\n"
         << "|  STACKFLOW DSA LAB  |  Linux x86_64 Memory Safety & Control-Flow Visualizer |\n"
         << "|  Author: Muhammad Abdullah Maaz (@krnlbash)  |  ABI: System V AMD64          |\n"
         << "+------------------------------------------------------------------------------+\n";
}

void Visualizer::render_frame_snapshot(const FrameSnapshot& snap) {
    cout << "\n+-----------------------------------------------------------------------------------------------+\n";
    cout << "| SNAPSHOT #" << left << setw(3) << snap.test_id
         << " | Target: " << setw(14) << snap.target_name
         << " | InputLen: " << setw(4) << snap.input_length
         << " | Exit: " << setw(3) << snap.exit_code
         << " | Sig: " << setw(19) << signal_label(snap.crash_signal) << "|\n";
    cout << "| Status: " << setw(86) << snap.status << "|\n";
    cout << "+--------+--------------------+--------------+------+------------------+------------------------+\n";
    cout << "| Offset | Virtual Address    | Bytes (LE)   | text | Field            | Integrity              |\n";
    cout << "+--------+--------------------+--------------+------+------------------+------------------------+\n";

    struct RowMeta {
        size_t offset;
        const char* field;
        uintptr_t addr;
        string integrity;
    };

    const string canary_status =
        (snap.canary_val == kDefaultCanaryMagic)
            ? "OK (0xcafebabe)"
            : ("CORRUPTED (" + format_hex32(snap.canary_val) + ")!");

    const string flag_status =
        (snap.auth_flag_val == 0U)
            ? "OK (0x00000000)"
            : ("HIJACKED (" + format_hex32(snap.auth_flag_val) + ")!");

    const string buf_status =
        (snap.status == "BLOCKED_BY_BOUNDS_CHECK")
            ? "BOUNDED (REJECTED >=16)"
            : (snap.input_length >= 16 ? "OVERFLOWED >=16B" : "WITHIN BOUNDS");

    const RowMeta rows[] = {
        {0x14, "canary_guard", snap.canary_addr, canary_status},
        {0x10, "auth_flag", snap.flag_addr, flag_status},
        {0x0c, "buffer[12..15]", snap.buffer_addr ? snap.buffer_addr + 0x0c : 0, buf_status},
        {0x08, "buffer[08..11]", snap.buffer_addr ? snap.buffer_addr + 0x08 : 0, buf_status},
        {0x04, "buffer[04..07]", snap.buffer_addr ? snap.buffer_addr + 0x04 : 0, buf_status},
        {0x00, "buffer[00..03]", snap.buffer_addr ? snap.buffer_addr + 0x00 : 0, buf_status},
    };

    for (size_t i = 0; i < 6; ++i) {
        const RowMeta& r = rows[i];
        ostringstream off_ss;
        off_ss << "+0x" << hex << setw(2) << setfill('0') << r.offset;
        const string addr_str = r.addr != 0 ? format_hex_ptr(r.addr) : "N/A";

        cout << "| " << left << setw(6) << off_ss.str()
             << " | " << setw(18) << addr_str
             << " | " << setw(12) << format_chunk_bytes(snap.raw_frame_bytes, r.offset)
             << " | " << setw(4) << format_ascii_chunk(snap.raw_frame_bytes, r.offset)
             << " | " << setw(16) << r.field
             << " | " << setw(22) << r.integrity << " |\n";
    }
    cout << "+--------+--------------------+--------------+------+------------------+------------------------+\n";
    cout << "  (High Address +0x14 at top -> Low Address +0x00 at bottom; writes grow upward)\n";
}

void Visualizer::render_call_stack(const CallStack& stack) {
    const vector<StackFrame> frames = stack.snapshot_top_to_bottom();
    cout << "\n=== ACTIVE LIFO CALL STACK (Depth: " << frames.size() << ") ===\n";
    if (frames.empty()) {
        cout << "  (empty)\n";
        return;
    }
    for (size_t i = 0; i < frames.size(); ++i) {
        const StackFrame& f = frames[i];
        cout << "  [" << i << "] Frame: " << f.function_name
             << " (buf_cap=" << f.buffer_capacity << "B)"
             << " | RBP=" << format_hex_ptr(f.rbp_address)
             << " | saved_RBP=" << format_hex_ptr(f.saved_rbp)
             << "\n      orig_RIP=" << format_hex_ptr(f.original_rip)
             << " | saved_RIP=" << format_hex_ptr(f.saved_rip)
             << (f.rip_corrupted ? "  [RIP CORRUPTED]" : "  [INTACT]")
             << "\n";
    }
}

void Visualizer::render_call_tree(const CallTree& tree) {
    cout << "\n=== N-ARY CALL TREE (DFS Pre-Order Visualization) ===\n";
    cout << tree.render_ascii();
}

void Visualizer::render_instruction_trace(ExecQueue<InstructionEvent>& trace_queue) {
    cout << "\n=== FIFO CPU INSTRUCTION REPLAY QUEUE ===\n";
    InstructionEvent ev;
    while (trace_queue.dequeue(ev)) {
        cout << "  Step " << setw(2) << ev.step_num
             << " | " << left << setw(10) << ev.mnemonic
             << " | @ " << setw(14) << format_hex_ptr(ev.address)
             << " | " << ev.detail
             << (ev.is_hijacked ? "  <-- [HIJACKED]" : "")
             << "\n";
    }
}

void Visualizer::render_dsa_telemetry(const DsaTelemetryStats& stats) {
    cout << "\n+-------------------+----------------------+-------------------------------+---------------+-------------------+\n"
         << "| Data Structure    | Implementation       | Security Lab Role             | Time (Key Op) | Runtime Telemetry |\n"
         << "+-------------------+----------------------+-------------------------------+---------------+-------------------+\n"
         << "| 1. FixedArray<N>  | Raw T data_[N]       | Bounds-checked stack buffer   | O(1) write    | checks="
         << left << setw(10) << stats.fixed_array_bounds_checks << " |\n"
         << "| 2. CallStack      | Custom LIFO nodes    | Track RBP & saved RIP frames  | O(1) push/pop | pushes="
         << setw(4) << stats.call_stack_pushes << " pops=" << setw(4) << stats.call_stack_pops << " |\n"
         << "| 3. SnapshotList   | Doubly linked list   | Bidirectional memory history  | O(1) step     | nodes="
         << setw(3) << stats.snapshot_count << " ops=" << setw(4) << stats.snapshot_traversals << " |\n"
         << "| 4. ExecQueue<T>   | Custom FIFO nodes    | Payload dispatch & trace play | O(1) enq/deq  | pay="
         << setw(3) << stats.payload_dequeued << " trc=" << setw(4) << stats.trace_dequeued << " |\n"
         << "| 5. CallTree       | N-ary tree + DFS     | Normal vs hijacked flow graph | O(V) DFS      | nodes="
         << setw(3) << stats.call_tree_nodes << " dfs=" << setw(4) << stats.call_tree_dfs_visits << " |\n"
         << "+-------------------+----------------------+-------------------------------+---------------+-------------------+\n";
}

}  // namespace stackflow
