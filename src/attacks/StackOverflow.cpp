#include "attacks/Attacks.hpp"

#include <string>
#include <vector>

#include "core/Memory.hpp"
#include "core/Telemetry.hpp"
#include "dsa/FixedArray.hpp"

namespace stackflow {

namespace {
// A 24-byte payload of 'A' (0x41): 16 fill the buffer, the rest hit the guards.
std::vector<std::uint8_t> payload() { return std::vector<std::uint8_t>(24, 0x41); }
}  // namespace

VulnInfo StackOverflowAttack::info() const {
    return VulnInfo{
        "A1", "Stack Buffer Overflow", "CWE-121", Category::SpatialMemory,
        "GuardedFrame<16> / FixedArray<char,16>", Severity::Critical,
        "An unchecked copy writes past a 16-byte buffer into adjacent state."};
}

std::string StackOverflowAttack::mitigation() const {
    return "FixedArray::write_checked refuses any index >= capacity in O(1) before the write.";
}

AttackResult StackOverflowAttack::run_vulnerable() {
    AttackResult r;
    GuardedFrame<16> frame;
    const auto in = payload();

    r.log.push_back("vuln_copy(): for (i = 0; i < len; ++i) buffer[i] = input[i];  // no bound");
    r.log.push_back("payload = 24 x 0x41 ('A') into a 16-byte buffer");
    frame.unchecked_copy(in.data(), in.size());

    r.hexdump.push_back("auth_flag  = " + hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.auth_flag), 4)
                        + "   (" + hex_val(frame.auth_flag, 8) + ")");
    r.hexdump.push_back("canary     = " + hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.canary), 4)
                        + "   (" + hex_val(frame.canary, 8) + ")");

    r.breached = frame.auth_bypassed();
    r.verdict = r.breached ? "AUTH_BYPASSED" : "INTACT";
    r.log.push_back(r.breached
        ? "auth_flag overwritten with 0x41414141: the overflow corrupted adjacent state."
        : "auth_flag intact.");
    if (r.breached) ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult StackOverflowAttack::run_hardened() {
    AttackResult r;
    FixedArray<std::uint8_t, 16> buf;
    const auto in = payload();

    r.log.push_back("hardened_copy(): for (i..) if (!write_checked(i, b)) reject;");
    std::size_t written = 0;
    bool rejected = false;
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (buf.write_checked(i, in[i])) {
            ++written;
        } else {
            rejected = true;
            break;
        }
    }
    Telemetry::instance().bounds_checks += buf.bounds_checks();
    if (rejected) ++Telemetry::instance().writes_blocked;

    r.breached = false;
    r.verdict = "BLOCKED";
    r.log.push_back("accepted " + std::to_string(written)
                    + " bytes, then write_checked rejected index 16 (>= capacity).");
    r.log.push_back("adjacent state never written: overflow stopped at the boundary.");
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
