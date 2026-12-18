#include "attacks/Attacks.hpp"

#include <cstdint>
#include <limits>
#include <string>

#include "core/Memory.hpp"
#include "core/Telemetry.hpp"

namespace stackflow {

namespace {
constexpr std::uint32_t kCount = 0x20000001u;  // ~536 million elements requested
constexpr std::uint32_t kElem = 16u;           // 16 bytes per element
}  // namespace

VulnInfo IntegerOverflowAttack::info() const {
    return VulnInfo{
        "A5", "Integer Overflow to Undersized Allocation", "CWE-190", Category::ArithmeticSafety,
        "ExecQueue capacity arithmetic", Severity::High,
        "count * size wraps, so a tiny buffer is allocated for a huge write."};
}

std::string IntegerOverflowAttack::mitigation() const {
    return "Check the multiplication for overflow (or use size_t with a guard) before allocating.";
}

AttackResult IntegerOverflowAttack::run_vulnerable() {
    AttackResult r;

    std::uint32_t total = kCount * kElem;  // 32-bit multiply wraps around
    std::uint64_t intended = static_cast<std::uint64_t>(kCount) * kElem;

    r.log.push_back("total = count * size  (uint32_t)");
    r.log.push_back("count = " + hex_val(kCount, 8) + ", size = " + std::to_string(kElem));
    r.hexdump.push_back("intended bytes (64-bit) = " + std::to_string(intended)
                        + " (" + hex_val(intended, 12) + ")");
    r.hexdump.push_back("allocated bytes (wrapped 32-bit) = " + std::to_string(total)
                        + " (" + hex_val(total, 8) + ")");

    r.breached = total < intended;  // the buffer is far smaller than the data
    r.verdict = "UNDERSIZED_ALLOC";
    r.log.push_back("malloc(" + std::to_string(total) + ") then writing "
                    + std::to_string(intended) + " bytes -> heap overflow.");
    if (r.breached) ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult IntegerOverflowAttack::run_hardened() {
    AttackResult r;

    r.log.push_back("if (size != 0 && count > UINT32_MAX / size) reject;  // checked multiply");
    bool overflow = (kElem != 0) &&
                    (kCount > std::numeric_limits<std::uint32_t>::max() / kElem);

    if (overflow) {
        ++Telemetry::instance().integer_overflows_caught;
        r.breached = false;
        r.verdict = "BLOCKED";
        r.log.push_back("count * size would overflow uint32_t -> allocation rejected, no write.");
        r.log.push_back("safe alternative: size_t arithmetic with an explicit overflow guard.");
    } else {
        r.breached = true;
        r.verdict = "UNEXPECTED";
    }
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
