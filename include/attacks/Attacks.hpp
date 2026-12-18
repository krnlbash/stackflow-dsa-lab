#pragma once

#include "core/Vulnerability.hpp"

// The seven weakness classes demonstrated by the lab. Each declares its static
// VulnInfo and mitigation inline; the vulnerable/hardened code paths live in the
// matching translation unit under src/attacks/.

namespace stackflow {

// A1 - Stack buffer overflow (spatial). Built on FixedArray / GuardedFrame.
class StackOverflowAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A2 - Off-by-one write (spatial). A single stray byte past the buffer.
class OffByOneAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A3 - Use-after-free (temporal). Built on InstrumentedAllocator.
class UseAfterFreeAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A4 - Double free (temporal). Built on InstrumentedAllocator.
class DoubleFreeAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A5 - Integer overflow to undersized allocation (arithmetic). Tied to ExecQueue sizing.
class IntegerOverflowAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A6 - Format string (injection). Attacker-controlled format specifiers.
class FormatStringAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

// A7 - Saved return-address overwrite (control flow). Built on CallStack / GuardedFrame.
class ReturnAddressAttack : public Vulnerability {
public:
    VulnInfo info() const override;
    AttackResult run_vulnerable() override;
    AttackResult run_hardened() override;
    std::string mitigation() const override;
};

}  // namespace stackflow
