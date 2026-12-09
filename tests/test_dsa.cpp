#include "common.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/CallTree.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/FixedArray.hpp"
#include "dsa/SnapshotList.hpp"

// Ensure assert() is never compiled out, even when the build passes -DNDEBUG.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;
using namespace stackflow;

namespace {

void test_fixed_array() {
    FixedArray<char, 8> arr;
    assert(arr.capacity() == 8);

    // Valid boundary writes at index 0 and N - 1.
    assert(arr.write_checked(0, 'A'));
    assert(arr.write_checked(7, 'Z'));

    // Out-of-bounds rejections at N and N + 5.
    assert(!arr.write_checked(8, 'X'));
    assert(!arr.write_checked(13, 'Y'));

    // Valid reads and exception check on out-of-range index.
    assert(arr.at_checked(0) == 'A');
    assert(arr.at_checked(7) == 'Z');
    bool threw = false;
    try {
        (void)arr.at_checked(8);
    } catch (const out_of_range&) {
        threw = true;
    }
    assert(threw);

    // Exact bounds_checks counter: 4 write_checked + 3 at_checked = 7.
    assert(arr.bounds_checks() == 7);
    assert(arr.writes_performed() == 2);

    // Unchecked write directly mutates raw contiguous storage.
    arr.write_unchecked(1, 'B');
    const char* raw_buf = arr.raw_ptr();
    assert(raw_buf[0] == 'A');
    assert(raw_buf[1] == 'B');
    assert(raw_buf[7] == 'Z');

    const vector<uint8_t> bytes = arr.to_bytes();
    assert(bytes.size() == 8);
    assert(bytes[0] == static_cast<uint8_t>('A'));
    assert(bytes[1] == static_cast<uint8_t>('B'));
    assert(bytes[7] == static_cast<uint8_t>('Z'));

    cout << "[PASS] test_fixed_array\n";
}

void test_call_stack() {
    CallStack stack;
    StackFrame popped;

    // Empty-stack underflow safety.
    assert(stack.empty());
    assert(stack.size() == 0);
    assert(stack.peek() == nullptr);
    assert(stack.peek_mut() == nullptr);
    assert(!stack.pop_frame(popped));
    assert(!stack.apply_overflow_to_top(48, 40, 0x401156ULL));

    // Single-frame push and pop.
    StackFrame single_f;
    single_f.function_name = "solo";
    single_f.saved_rip = 0x401000ULL;
    single_f.original_rip = 0x401000ULL;
    stack.push_frame(single_f);
    assert(stack.size() == 1);
    assert(stack.peek() != nullptr && stack.peek()->function_name == "solo");
    assert(stack.pop_frame(popped) && popped.function_name == "solo");
    assert(stack.empty());

    // Multi-frame LIFO order and saved_rip overflow simulation.
    StackFrame f1;
    f1.function_name = "main";
    f1.rbp_address = 0x7fffffffe080ULL;
    f1.saved_rbp = 0x7fffffffe0c0ULL;
    f1.original_rip = 0x401100ULL;
    f1.saved_rip = 0x401100ULL;

    StackFrame f2;
    f2.function_name = "process_packet";
    f2.rbp_address = 0x7fffffffe040ULL;
    f2.saved_rbp = 0x7fffffffe080ULL;
    f2.original_rip = 0x401200ULL;
    f2.saved_rip = 0x401200ULL;
    f2.buffer_capacity = 32;

    StackFrame f3;
    f3.function_name = "helper_fn";
    f3.rbp_address = 0x7fffffffe000ULL;
    f3.saved_rbp = 0x7fffffffe040ULL;
    f3.original_rip = 0x401300ULL;
    f3.saved_rip = 0x401300ULL;

    stack.push_frame(f1);
    stack.push_frame(f2);
    stack.push_frame(f3);
    assert(stack.size() == 3);
    assert(stack.peek()->function_name == "helper_fn");

    const uintptr_t hijack_addr = 0x0000000000401156ULL;
    assert(stack.apply_overflow_to_top(48, 40, hijack_addr));
    assert(stack.peek()->rip_corrupted);
    assert(stack.peek()->saved_rip == hijack_addr);
    assert(stack.peek()->saved_rbp == 0x4141414141414141ULL);

    assert(stack.pop_frame(popped) && popped.function_name == "helper_fn");
    assert(stack.pop_frame(popped) && popped.function_name == "process_packet");
    assert(stack.pop_frame(popped) && popped.function_name == "main");
    assert(stack.empty());
    assert(!stack.pop_frame(popped));

    cout << "[PASS] test_call_stack\n";
}

void test_snapshot_list() {
    SnapshotList list;

    // Empty-list traversal and corruption scan safety.
    assert(list.empty());
    assert(list.current() == nullptr);
    assert(list.cursor_index() == 0);
    assert(!list.step_forward());
    assert(!list.step_backward());
    assert(list.find_first_corruption() == nullptr);

    // Single-node boundary behavior.
    FrameSnapshot clean1;
    clean1.test_id = 1;
    clean1.status = "INTACT";
    clean1.auth_flag_val = 0;
    clean1.canary_val = kDefaultCanaryMagic;

    list.append(clean1);
    assert(list.size() == 1);
    assert(list.current()->test_id == 1);
    assert(!list.step_forward());
    assert(!list.step_backward());
    assert(list.find_first_corruption() == nullptr);

    // Multi-node bidirectional prev/next traversal with 0 corrupted nodes.
    FrameSnapshot clean2;
    clean2.test_id = 2;
    clean2.status = "BLOCKED_BY_BOUNDS_CHECK";
    clean2.auth_flag_val = 0;
    clean2.canary_val = kDefaultCanaryMagic;

    list.append(clean2);
    assert(list.find_first_corruption() == nullptr);
    list.reset_cursor();
    assert(list.current()->test_id == 1);
    assert(list.step_forward() && list.current()->test_id == 2);
    assert(!list.step_forward());
    assert(list.step_backward() && list.current()->test_id == 1);
    assert(!list.step_backward());

    // Multi-corruption case: find_first_corruption() must stop at the FIRST bad node.
    FrameSnapshot bad_first;
    bad_first.test_id = 3;
    bad_first.status = "AUTH_BYPASSED";
    bad_first.auth_flag_val = 0x41414141U;
    bad_first.canary_val = kDefaultCanaryMagic;

    FrameSnapshot bad_second;
    bad_second.test_id = 4;
    bad_second.status = "OVERFLOW_CORRUPTED";
    bad_second.auth_flag_val = 0x41414141U;
    bad_second.canary_val = 0x41414141U;

    list.append(bad_first);
    list.append(bad_second);
    list.reset_cursor();

    const FrameSnapshot* found_bad = list.find_first_corruption();
    assert(found_bad != nullptr);
    assert(found_bad->test_id == 3);
    assert(list.current()->test_id == 3);
    assert(list.step_forward() && list.current()->test_id == 4);
    assert(list.step_backward() && list.current()->test_id == 3);
    assert(list.traversal_ops() > 0);

    cout << "[PASS] test_snapshot_list\n";
}

void test_exec_queue() {
    ExecQueue<TestPayload> pq;
    TestPayload out;

    // Empty-queue safety.
    assert(pq.empty());
    assert(pq.front() == nullptr);
    assert(pq.rear() == nullptr);
    assert(!pq.dequeue(out));

    // Single-item enqueue/dequeue cycle.
    pq.enqueue({1, "solo", "ONE", false});
    assert(pq.size() == 1);
    assert(pq.front() != nullptr && pq.front()->id == 1);
    assert(pq.rear() != nullptr && pq.rear()->id == 1);
    assert(pq.dequeue(out) && out.id == 1 && out.data == "ONE");
    assert(pq.empty());
    assert(pq.front() == nullptr && pq.rear() == nullptr);
    assert(!pq.dequeue(out));

    // Second full cycle: strict multi-item FIFO order.
    pq.enqueue({2, "second", "TWO", false});
    pq.enqueue({3, "third", "THREE", false});
    pq.enqueue({4, "fourth", "FOUR", true});
    assert(pq.size() == 3);
    assert(pq.front()->id == 2);
    assert(pq.rear()->id == 4);

    assert(pq.dequeue(out) && out.id == 2);
    assert(pq.dequeue(out) && out.id == 3);
    assert(pq.dequeue(out) && out.id == 4 && out.is_hex_mode);
    assert(pq.empty());
    assert(pq.total_enqueued() == 4);
    assert(pq.total_dequeued() == 4);

    ExecQueue<InstructionEvent> iq;
    assert(iq.front() == nullptr);
    iq.enqueue({1, "CALL", 0x401000, "entry", false});
    iq.enqueue({2, "RET", 0x401200, "hijacked", true});
    InstructionEvent ev;
    assert(iq.dequeue(ev) && ev.mnemonic == "CALL");
    assert(iq.dequeue(ev) && ev.mnemonic == "RET" && ev.is_hijacked);

    cout << "[PASS] test_exec_queue\n";
}

void test_call_tree() {
    {
        CallTree tree;
        CallNode* root_node = tree.set_root("_start", 0x401000, "entry");
        CallNode* main_n = tree.add_call(root_node, "main", 0x401080);

        // Multi-branch N-ary insertion with deep leaf nodes.
        CallNode* init_n = tree.add_call(main_n, "init_config", 0x4010a0);
        tree.add_call(init_n, "load_policy", 0x4010c0, false, "branch-1 leaf");

        CallNode* proc_n = tree.add_call(main_n, "process_packet", 0x401120);
        CallNode* parse_n = tree.add_call(proc_n, "parse_header", 0x401140);
        tree.add_call(parse_n, "deep_checksum_leaf", 0x401160, false, "deep leaf");
        tree.add_call(proc_n, "privileged_target", 0x401190, true, "hijacked RIP");

        assert(tree.node_count() == 8);

        // Pre-order DFS lookup of deep leaf and hijacked node.
        CallNode* deep_leaf = tree.find_function("deep_checksum_leaf");
        assert(deep_leaf != nullptr);
        assert(deep_leaf->address == 0x401160ULL);

        CallNode* hijacked_n = tree.find_function("privileged_target");
        assert(hijacked_n != nullptr && hijacked_n->is_hijacked_edge);

        // Missing function returns nullptr safely.
        assert(tree.find_function("nonexistent_symbol") == nullptr);

        const string rendered = tree.render_ascii();
        assert(rendered.find("_start") != string::npos);
        assert(rendered.find("deep_checksum_leaf") != string::npos);
        assert(rendered.find("[HIJACKED EDGE] privileged_target") != string::npos);
        assert(tree.dfs_visits() > 0);

        // Explicit clear() verifies post-order subtree deletion.
        tree.clear();
        assert(tree.root() == nullptr);
        assert(tree.node_count() == 0);
        assert(tree.find_function("main") == nullptr);
    }

    cout << "[PASS] test_call_tree\n";
}

}  // namespace

int main() {
    test_fixed_array();
    test_call_stack();
    test_snapshot_list();
    test_exec_queue();
    test_call_tree();
    cout << "[PASS] All 5 custom C++17 DSA unit test suites passed.\n";
    return 0;
}
