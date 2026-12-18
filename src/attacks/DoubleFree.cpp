#include "attacks/Attacks.hpp"

#include <cstdint>
#include <string>

#include "core/Allocator.hpp"
#include "core/Telemetry.hpp"

namespace stackflow {

VulnInfo DoubleFreeAttack::info() const {
    return VulnInfo{
        "A4", "Double Free", "CWE-415", Category::TemporalMemory,
        "InstrumentedAllocator", Severity::High,
        "The same block is freed twice, corrupting the allocator's free list."};
}

std::string DoubleFreeAttack::mitigation() const {
    return "Track block liveness (or null the pointer after free) so the second free is a no-op.";
}

AttackResult DoubleFreeAttack::run_vulnerable() {
    AttackResult r;
    InstrumentedAllocator alloc;

    void* p = alloc.allocate(64);
    r.log.push_back("p = allocate(64)");
    bool first = alloc.deallocate(p);
    r.log.push_back(std::string("free(p) -> ") + (first ? "ok" : "rejected"));

    // The vulnerable code frees the same pointer a second time. A real glibc
    // heap would now have a corrupted tcache/fastbin, the classic double-free
    // exploitation primitive. The allocator reports the invalid free.
    bool second = alloc.deallocate(p);
    r.log.push_back(std::string("free(p) again -> ") + (second ? "ok" : "INVALID (already freed)"));

    r.breached = !second;  // "breach" = the double free was issued (would corrupt a real heap)
    r.verdict = "DOUBLE_FREE";
    r.log.push_back("a second free of a live-looking pointer is a heap-corruption primitive.");
    ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult DoubleFreeAttack::run_hardened() {
    AttackResult r;
    InstrumentedAllocator alloc;

    void* p = alloc.allocate(64);
    r.log.push_back("p = allocate(64)");
    alloc.deallocate(p);
    r.log.push_back("free(p); p = nullptr;  // defensive null-out");
    p = nullptr;

    // Guarded free: refuse any free of a non-live / null pointer.
    bool again = (p != nullptr) && alloc.deallocate(p);
    if (!again) {
        ++Telemetry::instance().double_free_caught;
        r.verdict = "BLOCKED";
        r.breached = false;
        r.log.push_back("the second free is skipped: p is null and the block is already dead.");
        r.log.push_back("RAII (unique_ptr) frees exactly once and makes a manual double free impossible.");
    } else {
        r.verdict = "UNEXPECTED";
        r.breached = true;
    }
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
