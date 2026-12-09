#pragma once

#include <cstddef>

// NOTE: method bodies are defined in ExecQueue.cpp using explicit template
// instantiations. To use ExecQueue<T> with a new type, add a corresponding
// `template class ExecQueue<T>;` line in ExecQueue.cpp.
namespace stackflow {

template <typename T>
class ExecQueue {
public:
    ExecQueue() = default;
    ~ExecQueue();

    ExecQueue(const ExecQueue&) = delete;
    ExecQueue& operator=(const ExecQueue&) = delete;

    void enqueue(const T& item);
    bool dequeue(T& out_item);
    const T* front() const;
    const T* rear() const;

    bool empty() const noexcept { return front_ == nullptr; }
    size_t size() const noexcept { return size_; }
    size_t total_enqueued() const noexcept { return total_enqueued_; }
    size_t total_dequeued() const noexcept { return total_dequeued_; }

    void clear();

private:
    struct QueueNode {
        T data;
        QueueNode* next = nullptr;

        explicit QueueNode(const T& item) : data(item) {}
    };

    QueueNode* front_ = nullptr;
    QueueNode* rear_ = nullptr;
    size_t size_ = 0;
    size_t total_enqueued_ = 0;
    size_t total_dequeued_ = 0;
};

}  // namespace stackflow
