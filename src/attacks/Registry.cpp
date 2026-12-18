#include "attacks/Attacks.hpp"
#include "core/Vulnerability.hpp"

namespace stackflow {

const char* severity_name(Severity s) {
    switch (s) {
        case Severity::Low: return "Low";
        case Severity::Medium: return "Medium";
        case Severity::High: return "High";
        case Severity::Critical: return "Critical";
    }
    return "?";
}

const char* category_name(Category c) {
    switch (c) {
        case Category::SpatialMemory: return "Spatial memory safety";
        case Category::TemporalMemory: return "Temporal memory safety";
        case Category::ArithmeticSafety: return "Arithmetic safety";
        case Category::Injection: return "Injection";
        case Category::ControlFlow: return "Control-flow integrity";
    }
    return "?";
}

std::vector<std::unique_ptr<Vulnerability>> make_attack_catalogue() {
    std::vector<std::unique_ptr<Vulnerability>> v;
    v.push_back(std::make_unique<StackOverflowAttack>());
    v.push_back(std::make_unique<OffByOneAttack>());
    v.push_back(std::make_unique<UseAfterFreeAttack>());
    v.push_back(std::make_unique<DoubleFreeAttack>());
    v.push_back(std::make_unique<IntegerOverflowAttack>());
    v.push_back(std::make_unique<FormatStringAttack>());
    v.push_back(std::make_unique<ReturnAddressAttack>());
    return v;
}

}  // namespace stackflow
