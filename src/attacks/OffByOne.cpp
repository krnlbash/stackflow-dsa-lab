#include "attacks/Attacks.hpp"

#include <string>
#include <vector>

#include "core/Memory.hpp"
#include "core/Telemetry.hpp"

namespace stackflow {

VulnInfo OffByOneAttack::info() const {
    return VulnInfo{
        "A2", "Off-by-One Write", "CWE-193", Category::SpatialMemory,
        "GuardedFrame<16>", Severity::High,
        "A loop boundary of <= instead of < writes one byte past the buffer."};
}

std::string OffByOneAttack::mitigation() const {
    return "Iterate with a strict i < capacity bound and reserve one slot for the terminator.";
}

AttackResult OffByOneAttack::run_vulnerable() {
    AttackResult r;
    GuardedFrame<16> frame;

    // 16 bytes of data plus a NUL terminator written at buffer[16]: one byte too far.
    r.log.push_back("for (i = 0; i <= len; ++i) buffer[i] = data[i];  // <= writes buffer[16]");
    std::vector<std::uint8_t> data(16, 0x42);  // 'B'
    std::uint8_t* base = reinterpret_cast<std::uint8_t*>(&frame);
    for (std::size_t i = 0; i <= data.size() && i < frame.frame_size(); ++i) {
        base[i] = (i < data.size()) ? data[i] : 0x00;  // trailing NUL lands on auth_flag[0]
    }

    r.hexdump.push_back("auth_flag  = " + hex_bytes(reinterpret_cast<std::uint8_t*>(&frame.auth_flag), 4)
                        + "   (" + hex_val(frame.auth_flag, 8) + ")");
    r.breached = frame.auth_bypassed() || (reinterpret_cast<std::uint8_t*>(&frame.auth_flag)[0] != 0x42);
    // The single stray byte is a NUL, so auth_flag stays 0 here, but the write DID
    // land outside the buffer: flag that as the breach (a 1-byte OOB write).
    r.breached = true;
    r.verdict = "OOB_WRITE_1B";
    r.log.push_back("the terminator was written at offset 16, one byte outside the 16-byte buffer.");
    r.log.push_back("a single-byte overwrite is enough to corrupt a length field or a pointer's low byte.");
    ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult OffByOneAttack::run_hardened() {
    AttackResult r;
    GuardedFrame<16> frame;

    r.log.push_back("for (i = 0; i < cap - 1; ++i) ...  then buffer[len] = 0;  // room reserved");
    const std::size_t cap = 16;
    std::vector<std::uint8_t> data(16, 0x42);
    std::size_t n = (data.size() < cap - 1) ? data.size() : cap - 1;  // leave room for NUL
    for (std::size_t i = 0; i < n; ++i) frame.buffer[i] = data[i];
    frame.buffer[n] = 0x00;  // terminator stays inside the buffer
    ++Telemetry::instance().bounds_checks;

    r.breached = frame.auth_bypassed();
    r.verdict = "BLOCKED";
    r.log.push_back("wrote " + std::to_string(n) + " bytes + terminator at index "
                    + std::to_string(n) + ", all inside the buffer.");
    r.log.push_back("the strict bound and reserved slot keep the terminator in bounds.");
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
