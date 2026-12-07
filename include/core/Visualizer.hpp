#pragma once

#include "common.hpp"
#include "dsa/CallStack.hpp"
#include "dsa/CallTree.hpp"
#include "dsa/ExecQueue.hpp"
#include "dsa/SnapshotList.hpp"

#include <cstddef>
#include <string>

using namespace std;

namespace stackflow {

struct DsaTelemetryStats {
    size_t fixed_array_bounds_checks = 0;
    size_t fixed_array_writes = 0;
    size_t call_stack_pushes = 0;
    size_t call_stack_pops = 0;
    size_t call_stack_depth = 0;
    size_t snapshot_count = 0;
    size_t snapshot_traversals = 0;
    size_t payload_enqueued = 0;
    size_t payload_dequeued = 0;
    size_t trace_enqueued = 0;
    size_t trace_dequeued = 0;
    size_t call_tree_nodes = 0;
    size_t call_tree_dfs_visits = 0;
};

class Visualizer {
public:
    static void print_banner();
    static void render_frame_snapshot(const FrameSnapshot& snap);
    static void render_call_stack(const CallStack& stack);
    static void render_call_tree(const CallTree& tree);
    static void render_instruction_trace(ExecQueue<InstructionEvent>& trace_queue);
    static void render_dsa_telemetry(const DsaTelemetryStats& stats);
    static void run_pure_dsa_walkthrough();
};

}  // namespace stackflow
