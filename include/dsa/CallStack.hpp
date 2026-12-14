#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace stackflow {

// One activation record (call frame) stored on the stack.
// saved_rip is the return address the function will jump back to when it ends.
struct StackFrame {
    std::string function_name;
    uintptr_t rbp_address = 0;   // this frame's base pointer
    uintptr_t saved_rbp = 0;     // caller's base pointer
    uintptr_t saved_rip = 0;     // return address
    size_t buffer_capacity = 0;  // size of a local buffer, if any (for display)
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

    bool empty() const noexcept { return top_ == nullptr; }
    size_t size() const noexcept { return size_; }
    size_t push_count() const noexcept { return push_count_; }
    size_t pop_count() const noexcept { return pop_count_; }

    void clear();
    std::vector<StackFrame> snapshot_top_to_bottom() const;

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
