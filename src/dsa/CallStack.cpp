#include "dsa/CallStack.hpp"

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
