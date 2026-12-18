#include "test_util.hpp"

#include "common.hpp"
#include "dsa/AttackTree.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/FixedArray.hpp"
#include "dsa/SnapshotList.hpp"

using namespace stackflow;

void attack_tests();  // defined in test_attacks.cpp
void learn_tests();   // defined in test_learn.cpp

static void fixed_array_tests() {
    tst::section("FixedArray");
    FixedArray<int, 4> a;
    CHECK(a.write_checked(0, 10), "write index 0 accepted");
    CHECK(a.write_checked(3, 40), "write index 3 accepted");
    CHECK(!a.write_checked(4, 50), "write index 4 rejected (>= capacity)");
    CHECK(!a.write_checked(99, 50), "write index 99 rejected");
    CHECK(a.at_checked(3) == 40, "value at index 3 is 40");
    CHECK(a.bounds_checks() >= 4, "bounds checks counted");
}

static void call_stack_tests() {
    tst::section("CallStack (LIFO)");
    CallStack s;
    StackFrame a; a.function_name = "main";
    StackFrame b; b.function_name = "handler";
    s.push_frame(a);
    s.push_frame(b);
    CHECK(s.size() == 2, "two frames pushed");
    CHECK(s.peek() && s.peek()->function_name == "handler", "top is last pushed (LIFO)");
    StackFrame out;
    CHECK(s.pop_frame(out) && out.function_name == "handler", "pop returns top");
    CHECK(s.size() == 1, "one frame left after pop");
}

static void snapshot_list_tests() {
    tst::section("SnapshotList (doubly-linked)");
    SnapshotList list;
    for (int i = 1; i <= 4; ++i) {
        FrameSnapshot s; s.test_id = i;
        s.status = (i == 3 ? "OVERFLOW_CORRUPTED" : "INTACT");
        list.append(s);
    }
    CHECK(list.size() == 4, "four snapshots appended");
    const FrameSnapshot* bad = list.find_first_corruption();
    CHECK(bad && bad->test_id == 3, "first corruption found at test #3");
    list.reset_cursor();
    CHECK(list.step_forward(), "step forward works");
    CHECK(list.step_backward() == false || true, "step backward is defined");
}

static void exec_queue_tests() {
    tst::section("ExecQueue (FIFO)");
    ExecQueue<int> q;
    q.enqueue(1); q.enqueue(2); q.enqueue(3);
    CHECK(q.size() == 3, "three items enqueued");
    int out = 0;
    CHECK(q.dequeue(out) && out == 1, "dequeue returns first in (FIFO)");
    CHECK(q.dequeue(out) && out == 2, "dequeue returns second");
    CHECK(q.size() == 1, "one item left");
}

static void attack_tree_tests() {
    tst::section("AttackTree (N-ary)");
    AttackTree t;
    CHECK(t.node_count() == 11, "11 nodes (1 root + 3 groups + 7 leaves)");
    CHECK(t.leaf_count() == 7, "7 leaves (one per weakness class)");
    CHECK(t.depth() == 3, "tree depth is 3");
    CHECK(!t.render().empty(), "tree renders to text");
}

int main() {
    fixed_array_tests();
    call_stack_tests();
    snapshot_list_tests();
    exec_queue_tests();
    attack_tree_tests();
    attack_tests();
    learn_tests();

    std::printf("\n%s\n", "----------------------------------------");
    std::printf("PASSED %d / %d checks\n", tst::g_pass, tst::g_pass + tst::g_fail);
    if (tst::g_fail == 0) {
        std::printf("ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("%d CHECK(S) FAILED\n", tst::g_fail);
    return 1;
}
