#include "attacks/Attacks.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include "core/Memory.hpp"
#include "core/Telemetry.hpp"
#include "dsa/CallStack.hpp"

namespace stackflow {

namespace {
constexpr std::uint64_t kAttackerTarget = 0x4141414141414141ull;  // where control would jump
std::vector<std::uint8_t> smash_payload() {
    // 32 bytes: 16 fill the buffer, 4 auth_flag, 4 canary, 8 overwrite saved_ret.
    std::vector<std::uint8_t> p(24, 0x41);
    for (int i = 0; i < 8; ++i) p.push_back(0x41);  // saved_ret bytes
    return p;
}
}  // namespace

VulnInfo ReturnAddressAttack::info() const {
    return VulnInfo{
        "A7", "Saved Return-Address Overwrite", "CWE-787", Category::ControlFlow,
        "CallStack / GuardedFrame<16>", Severity::Critical,
        "An overflow rewrites the saved return address to hijack control flow."};
}

std::string ReturnAddressAttack::mitigation() const {
    return "A stack canary between the buffer and saved_ret is checked before return; NX+ASLR+PIE harden further.";
}

AttackResult ReturnAddressAttack::run_vulnerable() {
    AttackResult r;
    CallStack stack;
    StackFrame f;
    f.function_name = "parse_request";
    f.saved_rip = GuardedFrame<16>::kLegitReturn;
    f.buffer_capacity = 16;
    stack.push_frame(f);

    GuardedFrame<16> frame;
    r.hexdump.push_back("saved_ret before = " + hex_val(frame.saved_ret, 16) + "  (legit code)");

    const auto p = smash_payload();
    frame.unchecked_copy(p.data(), p.size());  // no canary check anywhere
    // Mirror the corruption into the modelled call frame's return address.
    if (frame.return_hijacked()) {
        if (auto* top = stack.peek_mut()) top->saved_rip = kAttackerTarget;
    }

    r.hexdump.push_back("saved_ret after  = " + hex_val(frame.saved_ret, 16) + "  (attacker-controlled)");
    r.breached = frame.return_hijacked();
    r.verdict = "RIP_HIJACKED";
    r.log.push_back("32-byte overflow overwrote the saved return address; RET would jump to attacker code.");
    if (r.breached) ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult ReturnAddressAttack::run_hardened() {
    AttackResult r;
    GuardedFrame<16> frame;
    const auto p = smash_payload();

    r.log.push_back("compiler inserts a canary between the buffer and saved_ret (-fstack-protector).");
    frame.unchecked_copy(p.data(), p.size());  // the overflow still happens...

    if (frame.canary_tripped()) {
        // ...but __stack_chk_fail aborts before the function returns.
        ++Telemetry::instance().canaries_tripped;
        r.breached = false;
        r.verdict = "BLOCKED";
        r.hexdump.push_back("canary = " + hex_val(frame.canary, 8) + " != "
                            + hex_val(GuardedFrame<16>::kCanaryMagic, 8) + "  -> __stack_chk_fail");
        r.log.push_back("canary mismatch detected at return: process aborts before the hijacked RET.");
        r.log.push_back("NX makes the payload non-executable; ASLR+PIE randomise the target address.");
    } else {
        r.breached = true;
        r.verdict = "UNEXPECTED";
    }
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
