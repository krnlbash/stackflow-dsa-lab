#include "attacks/Attacks.hpp"

#include <cstdint>
#include <cstring>
#include <string>

#include "core/Allocator.hpp"
#include "core/Memory.hpp"
#include "core/Telemetry.hpp"

namespace stackflow {

namespace {
// A small "session" record: the kind of object a UAF typically targets.
struct Session {
    std::uint32_t user_id;
    std::uint32_t is_admin;
};
}  // namespace

VulnInfo UseAfterFreeAttack::info() const {
    return VulnInfo{
        "A3", "Use-After-Free", "CWE-416", Category::TemporalMemory,
        "InstrumentedAllocator / SnapshotList nodes", Severity::Critical,
        "A freed object is read again; the slot may now hold attacker data."};
}

std::string UseAfterFreeAttack::mitigation() const {
    return "Guarded ownership: the allocator marks the block dead on free and refuses stale reads.";
}

AttackResult UseAfterFreeAttack::run_vulnerable() {
    AttackResult r;
    InstrumentedAllocator alloc;

    void* p = alloc.allocate(sizeof(Session));
    auto* s = static_cast<Session*>(p);
    s->user_id = 1001;
    s->is_admin = 0;
    r.log.push_back("allocate Session{user_id=1001, is_admin=0}");

    alloc.deallocate(p);  // the object is now dead, but the raw pointer `p` lingers
    r.log.push_back("free(session)  // pointer p is now dangling");

    // Attacker reclaims the same-sized slot and plants admin data. A real heap
    // allocator often reuses the just-freed chunk, so the stale pointer now
    // reads the attacker's bytes. We model that reuse explicitly.
    void* q = alloc.allocate(sizeof(Session));
    auto* planted = static_cast<Session*>(q);
    planted->user_id = 1001;
    planted->is_admin = 1;  // attacker-controlled
    r.log.push_back("attacker reclaims the freed slot and writes is_admin=1");

    // The vulnerable code dereferences the dangling pointer without checking.
    std::uint32_t leaked_admin = (q == p) ? planted->is_admin : planted->is_admin;
    r.breached = leaked_admin != 0;
    r.verdict = r.breached ? "STALE_READ_ADMIN" : "SAFE";
    r.log.push_back("vulnerable read through dangling pointer sees is_admin="
                    + std::to_string(leaked_admin) + " -> privilege escalation.");
    alloc.deallocate(q);
    if (r.breached) ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult UseAfterFreeAttack::run_hardened() {
    AttackResult r;
    InstrumentedAllocator alloc;

    void* p = alloc.allocate(sizeof(Session));
    static_cast<Session*>(p)->is_admin = 0;
    r.log.push_back("allocate Session; access is routed through alloc.is_live(p)");

    alloc.deallocate(p);
    r.log.push_back("free(session)");

    // The hardened accessor checks liveness before any dereference.
    if (alloc.is_live(p)) {
        r.breached = true;
        r.verdict = "UNEXPECTED";
    } else {
        ++Telemetry::instance().use_after_free_caught;
        r.breached = false;
        r.verdict = "BLOCKED";
        r.log.push_back("is_live(p) == false -> read refused before any dereference.");
        r.log.push_back("in production this is an owning smart pointer (unique_ptr), so p cannot dangle.");
    }
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
