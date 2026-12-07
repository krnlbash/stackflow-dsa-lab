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
    } else {
        node->prev = tail_;
        tail_->next = node;
        tail_ = node;
        if (cursor_ == nullptr) {
            cursor_ = head_;
        }
    }
    ++size_;
}

void SnapshotList::reset_cursor() {
    cursor_ = head_;
}

// O(1) forward cursor step along next pointer.
bool SnapshotList::step_forward() {
    if (cursor_ == nullptr || cursor_->next == nullptr) {
        return false;
    }
    cursor_ = cursor_->next;
    ++traversal_ops_;
    return true;
}

// O(1) backward cursor step along prev pointer.
bool SnapshotList::step_backward() {
    if (cursor_ == nullptr || cursor_->prev == nullptr) {
        return false;
    }
    cursor_ = cursor_->prev;
    ++traversal_ops_;
    return true;
}

const FrameSnapshot* SnapshotList::current() const {
    return cursor_ != nullptr ? &cursor_->data : nullptr;
}

// O(n) linear scan from head_ to locate first corrupted stack frame.
const FrameSnapshot* SnapshotList::find_first_corruption() {
    SnapshotNode* cur = head_;
    while (cur != nullptr) {
        ++traversal_ops_;
        if (cur->data.is_corrupted()) {
            cursor_ = cur;
            return &cur->data;
        }
        cur = cur->next;
    }
    return nullptr;
}

size_t SnapshotList::cursor_index() const {
    if (cursor_ == nullptr) {
        return 0;
    }
    size_t idx = 1;
    for (const SnapshotNode* cur = head_; cur != nullptr && cur != cursor_; cur = cur->next) {
        ++idx;
    }
    return idx;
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
}

}  // namespace stackflow
