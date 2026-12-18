#include "dsa/ExecQueue.hpp"
#include "common.hpp"

using namespace std;

namespace stackflow {

template <typename T>
ExecQueue<T>::~ExecQueue() {
    clear();
}

// O(1) FIFO enqueue at rear_ pointer.
template <typename T>
void ExecQueue<T>::enqueue(const T& item) {
    QueueNode* node = new QueueNode(item);
    if (rear_ == nullptr) {
        front_ = node;
        rear_ = node;
    } else {
        rear_->next = node;
        rear_ = node;
    }
    ++size_;
    ++total_enqueued_;
}

// O(1) FIFO dequeue from front_ pointer.
template <typename T>
bool ExecQueue<T>::dequeue(T& out_item) {
    if (front_ == nullptr) {
        return false;
    }
    QueueNode* doomed = front_;
    out_item = doomed->data;
    front_ = doomed->next;
    if (front_ == nullptr) {
        rear_ = nullptr;
    }
    delete doomed;
    --size_;
    ++total_dequeued_;
    return true;
}

template <typename T>
const T* ExecQueue<T>::front() const {
    return front_ != nullptr ? &front_->data : nullptr;
}

template <typename T>
const T* ExecQueue<T>::rear() const {
    return rear_ != nullptr ? &rear_->data : nullptr;
}

template <typename T>
void ExecQueue<T>::clear() {
    QueueNode* cur = front_;
    while (cur != nullptr) {
        QueueNode* next_node = cur->next;
        delete cur;
        cur = next_node;
    }
    front_ = nullptr;
    rear_ = nullptr;
    size_ = 0;
}

// Explicit template instantiations for linker symbol resolution.
template class ExecQueue<int>;
template class ExecQueue<TestPayload>;
template class ExecQueue<InstructionEvent>;

}  // namespace stackflow
