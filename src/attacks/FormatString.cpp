#include "attacks/Attacks.hpp"

#include <string>

#include "core/Telemetry.hpp"

namespace stackflow {

namespace {
const char* kUserInput = "%x %x %x %n";  // attacker-controlled "log message"

int count_specifiers(const std::string& s) {
    int n = 0;
    for (std::size_t i = 0; i + 1 < s.size(); ++i) {
        if (s[i] == '%' && s[i + 1] != '%') ++n;
    }
    return n;
}
bool has_write_primitive(const std::string& s) {
    return s.find("%n") != std::string::npos;
}
}  // namespace

VulnInfo FormatStringAttack::info() const {
    return VulnInfo{
        "A6", "Format String", "CWE-134", Category::Injection,
        "Log string handling", Severity::High,
        "User input used as a printf format string can leak or write memory."};
}

std::string FormatStringAttack::mitigation() const {
    return "Never pass untrusted text as the format; use printf(\"%s\", input) with a fixed format.";
}

AttackResult FormatStringAttack::run_vulnerable() {
    AttackResult r;
    const std::string input = kUserInput;

    // The dangerous call is printf(input) -- we do NOT execute it. We statically
    // show what the attacker's specifiers would do.
    r.log.push_back("printf(input);        // input is attacker-controlled");
    r.log.push_back("input = \"" + input + "\"");
    int specs = count_specifiers(input);
    r.hexdump.push_back(std::to_string(specs) + " conversion specifiers would read arguments off the stack");
    if (has_write_primitive(input)) {
        r.hexdump.push_back("%n would WRITE the count-so-far to an address taken from the stack");
    }

    r.breached = specs > 0;
    r.verdict = has_write_primitive(input) ? "ARBITRARY_WRITE" : "INFO_LEAK";
    r.log.push_back("%x leaks stack words, %n gives an arbitrary write: full memory disclosure/control.");
    if (r.breached) ++Telemetry::instance().attacks_succeeded;
    return r;
}

AttackResult FormatStringAttack::run_hardened() {
    AttackResult r;
    const std::string input = kUserInput;

    r.log.push_back("printf(\"%s\", input);  // fixed format, data stays data");
    r.log.push_back("output: " + input + "   (specifiers printed literally, not interpreted)");
    ++Telemetry::instance().format_strings_rejected;

    r.breached = false;
    r.verdict = "BLOCKED";
    r.log.push_back("with a constant format string the input can never be read as code.");
    ++Telemetry::instance().attacks_blocked;
    return r;
}

}  // namespace stackflow
