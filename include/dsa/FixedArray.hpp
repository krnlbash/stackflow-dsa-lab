#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

using namespace std;

namespace stackflow {

// Fixed-capacity contiguous array wrapper.
// O(1) spatial bounds protection is enforced by the checked interface
// (write_checked() / at_checked()), while write_unchecked() and raw_ptr()
// are intentionally exposed to simulate raw, unchecked C-style array indexing.
template <typename T, size_t N>
class FixedArray {
public:
    FixedArray() : data_{}, bounds_checks_(0), writes_performed_(0) {}

    // O(1) bounds-checked write: rejects index >= N before touching stack memory.
    bool write_checked(size_t index, const T& value) {
        ++bounds_checks_;
        if (index >= N) {
            return false;
        }
        data_[index] = value;
        ++writes_performed_;
        return true;
    }

    // O(1) unchecked write: writes directly without checking bounds.
    void write_unchecked(size_t index, const T& value) {
        data_[index] = value;
        ++writes_performed_;
    }

    const T& at_checked(size_t index) const {
        ++bounds_checks_;
        if (index >= N) {
            throw out_of_range("FixedArray::at_checked index out of range");
        }
        return data_[index];
    }

    T& at_checked(size_t index) {
        ++bounds_checks_;
        if (index >= N) {
            throw out_of_range("FixedArray::at_checked index out of range");
        }
        return data_[index];
    }

    T* raw_ptr() noexcept { return data_; }
    const T* raw_ptr() const noexcept { return data_; }

    constexpr size_t capacity() const noexcept { return N; }
    size_t bounds_checks() const noexcept { return bounds_checks_; }
    size_t writes_performed() const noexcept { return writes_performed_; }

    void fill(const T& value) {
        for (size_t i = 0; i < N; ++i) {
            data_[i] = value;
        }
    }

    // O(N) serialization into raw bytes for stack memory hex dumps.
    vector<uint8_t> to_bytes() const {
        vector<uint8_t> out(N * sizeof(T), 0);
        if (N > 0) {
            memcpy(out.data(), data_, N * sizeof(T));
        }
        return out;
    }

private:
    T data_[N];
    mutable size_t bounds_checks_;
    size_t writes_performed_;
};

}  // namespace stackflow
