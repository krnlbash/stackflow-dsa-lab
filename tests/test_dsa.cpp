#include "common.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/CallTree.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/FixedArray.hpp"
#include "dsa/SnapshotList.hpp"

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
    assert(arr.write_checked(0, 'A'));
    assert(arr.write_checked(7, 'Z'));
    assert(!arr.write_checked(8, 'X'));
    assert(!arr.write_checked(100, 'Y'));
    assert(arr.bounds_checks() == 4);
    assert(arr.at_checked(0) == 'A');
    assert(arr.at_checked(7) == 'Z');

    bool threw = false;
    try {
        (void)arr.at_checked(8);
    } catch (const out_of_range&) {
        threw = true;
    }
    assert(threw);

    arr.write_unchecked(1, 'B');
    const vector<uint8_t> bytes = arr.to_bytes();
    assert(bytes.size() == 8);
    assert(bytes[0] == static_cast<uint8_t>('A'));
    assert(bytes[1] == static_cast<uint8_t>('B'));
    assert(bytes[7] == static_cast<uint8_t>('Z'));
}

void test_call_stack() {
    CallStack stack;
    assert(stack.empty());

    StackFrame main_f;
    main_f.function_name = "main";
    main_f.rbp_address = 0x7fffffffe050ULL;
    main_f.saved_rbp = 0x7fffffffe080ULL;
    main_f.original_rip = 0x401100ULL;
    main_f.saved_rip = 0x401100ULL;
    stack.push_frame(main_f);

    StackFrame child_f;
    child_f.function_name = "process_packet";
    child_f.rbp_address = 0x7fffffffe000ULL;
    child_f.saved_rbp = 0x7fffffffe050ULL;
    child_f.original_rip = 0x401200ULL;
    child_f.saved_rip = 0x401200ULL;
    child_f.buffer_capacity = 32;
    stack.push_frame(child_f);

    assert(stack.size() == 2);
    assert(stack.push_count() == 2);
    assert(stack.peek()->function_name == "process_packet");

    const uintptr_t hijack_addr = 0x0000000000401156ULL;
    const bool corrupted = stack.apply_overflow_to_top(48, 40, hijack_addr);
    assert(corrupted);
    assert(stack.peek()->rip_corrupted);
    assert(stack.peek()->saved_rip == hijack_addr);
    assert(stack.peek()->saved_rbp == 0x4141414141414141ULL);

    StackFrame popped;
    assert(stack.pop_frame(popped));
    assert(popped.function_name == "process_packet");
    assert(stack.pop_count() == 1);
    assert(stack.peek()->function_name == "main");
    assert(stack.pop_frame(popped));
    assert(stack.empty());
    assert(!stack.pop_frame(popped));
}

void test_snapshot_list() {
    SnapshotList list;
    assert(list.empty());
    assert(list.current() == nullptr);

    FrameSnapshot s1;
    s1.test_id = 1;
    s1.status = "INTACT";
    s1.auth_flag_val = 0;
    s1.canary_val = kDefaultCanaryMagic;

    FrameSnapshot s2;
    s2.test_id = 2;
    s2.status = "AUTH_BYPASSED";
    s2.auth_flag_val = 0x41414141U;
    s2.canary_val = kDefaultCanaryMagic;

    FrameSnapshot s3;
    s3.test_id = 3;
    s3.status = "BLOCKED_BY_BOUNDS_CHECK";
    s3.auth_flag_val = 0;
    s3.canary_val = kDefaultCanaryMagic;

    list.append(s1);
    list.append(s2);
    list.append(s3);

    assert(list.size() == 3);
    assert(list.current()->test_id == 1);
    assert(!list.step_backward());
    assert(list.step_forward());
    assert(list.current()->test_id == 2);
    assert(list.step_forward());
    assert(list.current()->test_id == 3);
    assert(!list.step_forward());
    assert(list.step_backward());
    assert(list.current()->test_id == 2);

    list.reset_cursor();
    assert(list.current()->test_id == 1);
    const FrameSnapshot* bad = list.find_first_corruption();
    assert(bad != nullptr);
    assert(bad->test_id == 2);
    assert(list.current()->test_id == 2);
    assert(list.traversal_ops() > 0);
}

void test_exec_queue() {
    ExecQueue<TestPayload> pq;
    assert(pq.empty());

    pq.enqueue({1, "first", "AAA", false});
    pq.enqueue({2, "second", "BBB", false});
    pq.enqueue({3, "third", "CCC", true});

    assert(pq.size() == 3);
    assert(pq.total_enqueued() == 3);
    assert(pq.front()->id == 1);

    TestPayload out;
    assert(pq.dequeue(out) && out.id == 1 && out.data == "AAA");
    assert(pq.dequeue(out) && out.id == 2 && out.data == "BBB");
    assert(pq.dequeue(out) && out.id == 3 && out.is_hex_mode);
    assert(pq.empty());
    assert(pq.total_dequeued() == 3);
    assert(!pq.dequeue(out));

    ExecQueue<InstructionEvent> iq;
    iq.enqueue({1, "CALL", 0x401000, "entry", false});
    iq.enqueue({2, "RET", 0x401200, "hijacked", true});
    InstructionEvent ev;
    assert(iq.dequeue(ev) && ev.mnemonic == "CALL");
    assert(iq.dequeue(ev) && ev.mnemonic == "RET" && ev.is_hijacked);
}

void test_call_tree() {
    CallTree tree;
    CallNode* root_node = tree.set_root("_start", 0x401000, "entry");
    CallNode* main_n = tree.add_call(root_node, "main", 0x401080);
    CallNode* proc_n = tree.add_call(main_n, "process_packet", 0x401120);
    tree.add_call(proc_n, "privileged_target", 0x401190, true, "hijacked RIP");

    assert(tree.node_count() == 4);
    CallNode* found = tree.find_function("privileged_target");
    assert(found != nullptr);
    assert(found->is_hijacked_edge);
    assert(tree.find_function("nonexistent") == nullptr);

    const string rendered = tree.render_ascii();
    assert(rendered.find("_start") != string::npos);
    assert(rendered.find("[HIJACKED EDGE] privileged_target") != string::npos);
    assert(rendered.find("└── ") != string::npos);
    assert(tree.dfs_visits() > 0);
}

}  // namespace

int main() {
    test_fixed_array();
    test_call_stack();
    test_snapshot_list();
    test_exec_queue();
    test_call_tree();
    cout << "[PASS] All 5 custom C++17 DSA unit tests passed.\n";
    return 0;
}
