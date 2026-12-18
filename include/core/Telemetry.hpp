#pragma once

#include <cstddef>

namespace stackflow {

// Process-wide counters, so every scenario contributes to one telemetry table.
// A plain Meyers singleton: zero-initialised on first use, no global ctor order
// problems, single-threaded by design (the lab runs one scenario at a time).
struct Telemetry {
    std::size_t scenarios_run = 0;
    std::size_t attacks_succeeded = 0;   // breaches in the vulnerable paths
    std::size_t attacks_blocked = 0;     // stops in the hardened paths

    std::size_t bounds_checks = 0;       // FixedArray guard evaluations
    std::size_t writes_blocked = 0;      // out-of-bounds writes refused
    std::size_t allocations = 0;         // InstrumentedAllocator allocations
    std::size_t frees = 0;               // valid frees
    std::size_t use_after_free_caught = 0;
    std::size_t double_free_caught = 0;
    std::size_t integer_overflows_caught = 0;
    std::size_t format_strings_rejected = 0;
    std::size_t canaries_tripped = 0;

    static Telemetry& instance() {
        static Telemetry t;
        return t;
    }

    void reset() { *this = Telemetry{}; }
};

}  // namespace stackflow
