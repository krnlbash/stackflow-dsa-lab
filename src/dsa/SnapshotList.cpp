#include "dsa/SnapshotList.hpp"

using namespace std;

namespace stackflow {

SnapshotList::~SnapshotList() {
    clear();
}

// O(1) append at tail_ of doubly-linked list.
void SnapshotList::append(const FrameSnapshot& snap) {
    SnapshotNode* node = new SnapshotNode(snap);
    if (tail_ == nullptr) {
        head_ = node;
        tail_ = node;
        cursor_ = node;
        cursor_index_ = 1;
    } else {
        node->prev = tail_;
        tail_->next = node;
        tail_ = node;
        if (cursor_ == nullptr) {
            cursor_ = head_;
            cursor_index_ = 1;
        }
    }
    ++size_;
}

void SnapshotList::reset_cursor() {
    cursor_ = head_;
    cursor_index_ = (head_ != nullptr) ? 1 : 0;
}

// O(1) forward cursor step along next pointer.
bool SnapshotList::step_forward() {
    if (cursor_ == nullptr || cursor_->next == nullptr) {
        return false;
    }
    cursor_ = cursor_->next;
    ++cursor_index_;
    ++traversal_ops_;
    return true;
}

// O(1) backward cursor step along prev pointer.
bool SnapshotList::step_backward() {
    if (cursor_ == nullptr || cursor_->prev == nullptr) {
        return false;
    }
    cursor_ = cursor_->prev;
    --cursor_index_;
    ++traversal_ops_;
    return true;
}

const FrameSnapshot* SnapshotList::current() const {
    return cursor_ != nullptr ? &cursor_->data : nullptr;
}

// O(n) linear scan from head_ to locate first corrupted stack frame.
const FrameSnapshot* SnapshotList::find_first_corruption() {
    size_t idx = 1;
    SnapshotNode* cur = head_;
    while (cur != nullptr) {
        ++traversal_ops_;
        if (cur->data.is_corrupted()) {
            cursor_ = cur;
            cursor_index_ = idx;
            return &cur->data;
        }
        cur = cur->next;
        ++idx;
    }
    return nullptr;
}

size_t SnapshotList::cursor_index() const {
    return cursor_index_;
}

void SnapshotList::clear() {
    SnapshotNode* cur = head_;
    while (cur != nullptr) {
        SnapshotNode* next_node = cur->next;
        delete cur;
        cur = next_node;
    }
    head_ = nullptr;
    tail_ = nullptr;
    cursor_ = nullptr;
    size_ = 0;
    cursor_index_ = 0;
}

}  // namespace stackflow
