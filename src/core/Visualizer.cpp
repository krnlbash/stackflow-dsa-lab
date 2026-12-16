#include "core/Visualizer.hpp"
#include "dsa/FixedArray.hpp"

#include <cctype>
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

}  // namespace

void Visualizer::print_banner() {
    cout << "\n"
         << "+------------------------------------------------------------------------------+\n"
         << "|  STACKFLOW DSA LAB                                                            |\n"
         << "|  Four from-scratch data structures + a safe buffer-overflow demonstration    |\n"
         << "+------------------------------------------------------------------------------+\n";
}

void Visualizer::render_frame_snapshot(const FrameSnapshot& snap) {
    cout << "\n+-----------------------------------------------------------------------------------------------+\n";
    cout << "| SNAPSHOT #" << left << setw(3) << snap.test_id
         << " | Target: " << setw(14) << snap.target_name
         << " | InputLen: " << setw(4) << snap.input_length
         << " | Result: " << setw(31) << snap.status << "|\n";
    cout << "+--------+--------------------+--------------+------+------------------+------------------------+\n";
    cout << "| Offset | Address            | Bytes (LE)   | text | Field            | Integrity              |\n";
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
            : ("OVERWRITTEN (" + format_hex32(snap.canary_val) + ")");

    const string flag_status =
        (snap.auth_flag_val == 0U)
            ? "OK (0x00000000)"
            : ("OVERWRITTEN (" + format_hex32(snap.auth_flag_val) + ")");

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
    cout << "  (buffer[16] at the bottom; the two fields that sit right after it are at the top)\n";
}

void Visualizer::render_call_stack(const CallStack& stack) {
    const vector<StackFrame> frames = stack.snapshot_top_to_bottom();
    cout << "\n=== CALL STACK (LIFO, depth " << frames.size() << ") ===\n";
    if (frames.empty()) {
        cout << "  (empty)\n";
        return;
    }
    for (size_t i = 0; i < frames.size(); ++i) {
        const StackFrame& f = frames[i];
        cout << "  [" << i << "] " << f.function_name;
        if (f.buffer_capacity > 0) {
            cout << "  (local buffer: " << f.buffer_capacity << "B)";
        }
        cout << "\n";
    }
    cout << "  (top of the stack = most recently called function)\n";
}

void Visualizer::render_dsa_telemetry(const DsaTelemetryStats& stats) {
    cout << "\n+-------------------+----------------------+-------------------------------+---------------+-------------------+\n"
         << "| Data Structure    | Implementation       | Role in the Lab               | Time (Key Op) | Runtime Telemetry |\n"
         << "+-------------------+----------------------+-------------------------------+---------------+-------------------+\n"
         << "| 1. FixedArray<N>  | Raw T data_[N]       | Bounds-checked stack buffer   | O(1) write    | checks="
         << left << setw(10) << stats.fixed_array_bounds_checks << " |\n"
         << "| 2. CallStack      | Custom LIFO nodes    | Track call frames (LIFO)      | O(1) push/pop | pushes="
         << setw(4) << stats.call_stack_pushes << " pops=" << setw(4) << stats.call_stack_pops << " |\n"
         << "| 3. SnapshotList   | Doubly linked list   | Bidirectional memory history  | O(1) step     | nodes="
         << setw(3) << stats.snapshot_count << " ops=" << setw(4) << stats.snapshot_traversals << " |\n"
         << "| 4. ExecQueue<T>   | Custom FIFO nodes    | Payload dispatch (FIFO order) | O(1) enq/deq  | payloads="
         << setw(7) << stats.payload_dequeued << " |\n"
         << "+-------------------+----------------------+-------------------------------+---------------+-------------------+\n";
}

void Visualizer::run_pure_dsa_walkthrough() {
    cout << "\n================================================================================\n"
         << "  PURE DSA OPERATIONS & POINTER TRACE (In-Memory)\n"
         << "================================================================================\n";

    // 1. FixedArray<char, 8>
    cout << "\n[1/4] FixedArray<char, 8>  (O(1) Checked Indexing vs Raw Storage)\n";
    FixedArray<char, 8> arr;
    arr.fill('.');
    const bool ok0 = arr.write_checked(0, 'S');
    const bool ok7 = arr.write_checked(7, 'F');
    const bool ok8 = arr.write_checked(8, 'X');
    cout << "  write_checked(0, 'S') -> " << (ok0 ? "ALLOWED" : "BLOCKED") << " [O(1)]\n"
         << "  write_checked(7, 'F') -> " << (ok7 ? "ALLOWED" : "BLOCKED") << " [O(1)]\n"
         << "  write_checked(8, 'X') -> " << (ok8 ? "ALLOWED" : "BLOCKED (index >= 8)") << " [O(1)]\n"
         << "  Counters: bounds_checks=" << arr.bounds_checks()
         << ", writes_performed=" << arr.writes_performed() << "\n"
         << "  Raw storage bytes: \"";
    const char* raw_buf = arr.raw_ptr();
    for (size_t i = 0; i < arr.capacity(); ++i) {
        cout << raw_buf[i];
    }
    cout << "\"\n";

    // 2. ExecQueue<InstructionEvent>
    cout << "\n[2/4] ExecQueue<InstructionEvent>  (O(1) Enqueue at rear_ / Dequeue at front_)\n";
    ExecQueue<InstructionEvent> trace_q;
    trace_q.enqueue({1, "CALL", 0x401010, "enter process_packet()"});
    trace_q.enqueue({2, "MOV", 0x401024, "load buffer pointer"});
    trace_q.enqueue({3, "RET", 0x401050, "return to main()"});

    const InstructionEvent* q_front = trace_q.front();
    const InstructionEvent* q_rear = trace_q.rear();
    cout << "  Enqueued 3 events [O(1) each] -> size=" << trace_q.size() << "\n";
    if (q_front != nullptr && q_rear != nullptr) {
        cout << "  Pointers: front=" << q_front->mnemonic << " (step " << q_front->step_num << ")"
             << " | rear=" << q_rear->mnemonic << " (step " << q_rear->step_num << ")\n";
    }
    InstructionEvent ev;
    while (trace_q.dequeue(ev)) {
        cout << "  dequeue() [O(1)] -> step " << ev.step_num
             << " (" << ev.mnemonic << ": " << ev.detail << ")"
             << " | remaining size=" << trace_q.size() << "\n";
    }

    // 3. CallStack
    cout << "\n[3/4] CallStack  (O(1) LIFO Frame Push, Peek, and Pop)\n";
    CallStack stack;
    StackFrame f1{"main", 0, 0, 0, 0};
    StackFrame f2{"process_packet", 0, 0, 0, 32};
    StackFrame f3{"helper_fn", 0, 0, 0, 16};

    stack.push_frame(f1);
    cout << "  push_frame(main)           [O(1)] -> depth=" << stack.size() << "\n";
    stack.push_frame(f2);
    cout << "  push_frame(process_packet) [O(1)] -> depth=" << stack.size() << "\n";
    stack.push_frame(f3);
    cout << "  push_frame(helper_fn)      [O(1)] -> depth=" << stack.size() << "\n";

    const StackFrame* top_ptr = stack.peek();
    if (top_ptr != nullptr) {
        cout << "  peek() [O(1)] -> top=" << top_ptr->function_name << "\n";
    }

    StackFrame popped;
    while (stack.pop_frame(popped)) {
        cout << "  pop_frame() [O(1)] -> popped=" << popped.function_name
             << ", remaining depth=" << stack.size() << "\n";
    }

    // 4. SnapshotList
    cout << "\n[4/4] SnapshotList  (O(1) Doubly-Linked prev/next Steps & O(n) Corruption Scan)\n";
    SnapshotList history;
    FrameSnapshot s1;
    s1.test_id = 1;
    s1.target_name = "sim_frame";
    s1.status = "INTACT";
    s1.auth_flag_val = 0x00000000U;
    s1.canary_val = kDefaultCanaryMagic;

    FrameSnapshot s2;
    s2.test_id = 2;
    s2.target_name = "sim_frame";
    s2.status = "AUTH_BYPASSED";
    s2.auth_flag_val = 0x41414141U;
    s2.canary_val = kDefaultCanaryMagic;

    FrameSnapshot s3;
    s3.test_id = 3;
    s3.target_name = "sim_frame";
    s3.status = "OVERFLOW_CORRUPTED";
    s3.auth_flag_val = 0x41414141U;
    s3.canary_val = 0x41414141U;

    history.append(s1);
    history.append(s2);
    history.append(s3);
    history.reset_cursor();
    cout << "  Appended 3 snapshots [O(1) each] -> cursor at #" << history.current()->test_id
         << " (" << history.current()->status << ")\n";

    while (history.step_forward()) {
        cout << "  step_forward()  [O(1) via next] -> cursor at #" << history.current()->test_id
             << " (" << history.current()->status << ")\n";
    }
    while (history.step_backward()) {
        cout << "  step_backward() [O(1) via prev] -> cursor at #" << history.current()->test_id
             << " (" << history.current()->status << ")\n";
    }

    const FrameSnapshot* first_bad = history.find_first_corruption();
    if (first_bad != nullptr) {
        cout << "  find_first_corruption() [O(n)] -> located #" << first_bad->test_id
             << " (" << first_bad->status << "), total traversal_ops="
             << history.traversal_ops() << "\n";
    }
}

}  // namespace stackflow
