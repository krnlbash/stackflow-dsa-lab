#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

namespace stackflow {

struct StackFrame {
    string function_name;
    uintptr_t rbp_address = 0;
    uintptr_t saved_rbp = 0;
    uintptr_t saved_rip = 0;
    uintptr_t original_rip = 0;
    size_t buffer_capacity = 0;
    bool rip_corrupted = false;
};

class CallStack {
public:
    CallStack() = default;
    ~CallStack();

    CallStack(const CallStack&) = delete;
    CallStack& operator=(const CallStack&) = delete;

    void push_frame(const StackFrame& frame);
    bool pop_frame(StackFrame& out_frame);

    const StackFrame* peek() const;
    StackFrame* peek_mut();

    bool apply_overflow_to_top(size_t payload_bytes,
                               size_t offset_to_rip,
                               uintptr_t injected_addr);

    bool empty() const noexcept { return top_ == nullptr; }
    size_t size() const noexcept { return size_; }
    size_t push_count() const noexcept { return push_count_; }
    size_t pop_count() const noexcept { return pop_count_; }

    void clear();
    vector<StackFrame> snapshot_top_to_bottom() const;

private:
    struct CallStackNode {
        StackFrame frame;
        CallStackNode* next = nullptr;
    };

    CallStackNode* top_ = nullptr;
    size_t size_ = 0;
    size_t push_count_ = 0;
    size_t pop_count_ = 0;
};

}  // namespace stackflow
