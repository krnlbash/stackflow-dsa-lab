#pragma once

#include <cstddef>
#include <cstdint>
#include <new>
#include <unordered_map>

#include "core/Telemetry.hpp"

namespace stackflow {

// A thin heap-allocator wrapper that keeps a shadow record of every block it
// hands out: its size and whether it is still live. This lets the hardened
// scenarios detect temporal-safety violations (use-after-free, double-free,
// invalid free) deterministically, the same bugs AddressSanitizer catches at
// runtime in the poc/ build. The lab never dereferences freed memory itself.
class InstrumentedAllocator {
public:
    struct Block {
        std::size_t size = 0;
        bool live = false;
        std::uint64_t generation = 0;  // bumped on free, so stale handles are visible
    };

    // Allocate `n` bytes and start tracking the block.
    void* allocate(std::size_t n) {
        void* p = ::operator new(n);
        blocks_[p] = Block{n, true, next_generation_++};
        ++Telemetry::instance().allocations;
        return p;
    }

    // Free `p`. Returns false (without touching the heap) when `p` was never
    // handed out by this allocator or is already freed: that is exactly the
    // double-free / invalid-free condition.
    bool deallocate(void* p) {
        auto it = blocks_.find(p);
        if (it == blocks_.end() || !it->second.live) {
            ++Telemetry::instance().double_free_caught;
            return false;
        }
        it->second.live = false;
        ::operator delete(p);
        ++Telemetry::instance().frees;
        return true;
    }

    // True only while the block is still allocated. A guarded read calls this
    // before dereferencing, turning a use-after-free into a safe refusal.
    bool is_live(const void* p) const {
        auto it = blocks_.find(const_cast<void*>(p));
        return it != blocks_.end() && it->second.live;
    }

    const Block* describe(const void* p) const {
        auto it = blocks_.find(const_cast<void*>(p));
        return it == blocks_.end() ? nullptr : &it->second;
    }

private:
    std::unordered_map<void*, Block> blocks_;
    std::uint64_t next_generation_ = 1;
};

}  // namespace stackflow
