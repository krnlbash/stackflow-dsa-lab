#pragma once

#include "common.hpp"
#include <cstddef>

namespace stackflow {

struct SnapshotNode {
    FrameSnapshot data;
    SnapshotNode* prev = nullptr;
    SnapshotNode* next = nullptr;

    explicit SnapshotNode(const FrameSnapshot& snap) : data(snap) {}
};

// Doubly-linked list of FrameSnapshot nodes with non-copyable RAII ownership
// (= delete copy constructor and copy assignment operator + explicit destructor).
class SnapshotList {
public:
    SnapshotList() = default;
    ~SnapshotList();

    SnapshotList(const SnapshotList&) = delete;
    SnapshotList& operator=(const SnapshotList&) = delete;

    void append(const FrameSnapshot& snap);

    void reset_cursor();
    bool step_forward();
    bool step_backward();

    const FrameSnapshot* current() const;
    const FrameSnapshot* find_first_corruption();

    bool empty() const noexcept { return size_ == 0; }
    size_t size() const noexcept { return size_; }
    size_t traversal_ops() const noexcept { return traversal_ops_; }
    size_t cursor_index() const;

    void clear();

private:
    SnapshotNode* head_ = nullptr;
    SnapshotNode* tail_ = nullptr;
    SnapshotNode* cursor_ = nullptr;
    size_t size_ = 0;
    size_t cursor_index_ = 0;
    mutable size_t traversal_ops_ = 0;
};

}  // namespace stackflow
