#include "dsa/CallStack.hpp"

#include <algorithm>

using namespace std;

namespace stackflow {

CallStack::~CallStack() {
    clear();
}

// O(1) LIFO push: inserts a new stack frame at top_.
void CallStack::push_frame(const StackFrame& frame) {
    CallStackNode* node = new CallStackNode{frame, top_};
    top_ = node;
    ++size_;
    ++push_count_;
}

// O(1) LIFO pop: removes and returns the active stack frame.
bool CallStack::pop_frame(StackFrame& out_frame) {
    if (top_ == nullptr) {
        return false;
    }
    CallStackNode* doomed = top_;
    out_frame = doomed->frame;
    top_ = doomed->next;
    delete doomed;
    --size_;
    ++pop_count_;
    return true;
}

const StackFrame* CallStack::peek() const {
    return top_ != nullptr ? &top_->frame : nullptr;
}

StackFrame* CallStack::peek_mut() {
    return top_ != nullptr ? &top_->frame : nullptr;
}

// Models linear x86_64 stack overwriting upward through saved RBP and saved RIP.
bool CallStack::apply_overflow_to_top(size_t payload_bytes,
                                      size_t offset_to_rip,
                                      uintptr_t injected_addr) {
    if (top_ == nullptr) {
        return false;
    }

    StackFrame& top_frame = top_->frame;
    const size_t ptr_bytes = sizeof(uintptr_t);

    // Overwrite saved RBP (8 bytes immediately below saved RIP) with 0x41 ('A').
    if (offset_to_rip >= ptr_bytes) {
        const size_t offset_to_rbp = offset_to_rip - ptr_bytes;
        if (payload_bytes > offset_to_rbp) {
            const size_t rbp_overwrite = min(ptr_bytes, payload_bytes - offset_to_rbp);
            for (size_t i = 0; i < rbp_overwrite; ++i) {
                const uintptr_t shift = i * 8U;
                top_frame.saved_rbp &= ~(static_cast<uintptr_t>(0xFFU) << shift);
                top_frame.saved_rbp |= (static_cast<uintptr_t>(0x41U) << shift);
            }
        }
    }

    // Overwrite saved RIP in Little-Endian byte order with injected_addr.
    if (payload_bytes > offset_to_rip) {
        const size_t rip_overwrite = min(ptr_bytes, payload_bytes - offset_to_rip);
        for (size_t i = 0; i < rip_overwrite; ++i) {
            const uintptr_t shift = i * 8U;
            const uintptr_t byte_val = (injected_addr >> shift) & 0xFFU;
            top_frame.saved_rip &= ~(static_cast<uintptr_t>(0xFFU) << shift);
            top_frame.saved_rip |= (byte_val << shift);
        }
        top_frame.rip_corrupted = (top_frame.saved_rip != top_frame.original_rip);
    }

    return top_frame.rip_corrupted;
}

void CallStack::clear() {
    while (top_ != nullptr) {
        CallStackNode* next_node = top_->next;
        delete top_;
        top_ = next_node;
    }
    size_ = 0;
}

vector<StackFrame> CallStack::snapshot_top_to_bottom() const {
    vector<StackFrame> frames;
    frames.reserve(size_);
    for (const CallStackNode* cur = top_; cur != nullptr; cur = cur->next) {
        frames.push_back(cur->frame);
    }
    return frames;
}

}  // namespace stackflow
