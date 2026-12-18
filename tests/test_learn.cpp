#include "test_util.hpp"

#include "learn/Lessons.hpp"

using namespace stackflow;

// The quiz question bank must be internally consistent: enough questions, a mix
// of vulnerable and safe, a CWE on every vulnerable one, and an explanation on
// each. (The interactive flow itself is driven by stdin, so it is not unit-tested.)
void learn_tests() {
    tst::section("spot-the-bug question bank");
    auto items = challenge_items();
    CHECK(items.size() >= 6, "at least 6 quiz questions");

    int vuln = 0, safe = 0;
    bool all_explained = true, vuln_have_cwe = true;
    for (const auto& it : items) {
        if (it.snippet.empty()) all_explained = false;
        if (it.explanation.empty()) all_explained = false;
        if (it.vulnerable) {
            ++vuln;
            if (it.cwe.empty()) vuln_have_cwe = false;
        } else {
            ++safe;
        }
    }
    CHECK(vuln > 0, "quiz has vulnerable examples");
    CHECK(safe > 0, "quiz has safe examples (not all are bugs)");
    CHECK(all_explained, "every question has a snippet and an explanation");
    CHECK(vuln_have_cwe, "every vulnerable question carries a CWE id");

    tst::section("sandbox boundary logic");
    CHECK(std::string(sandbox_verdict(16)) == "INTACT", "16 bytes is safe");
    CHECK(std::string(sandbox_verdict(17)) == "AUTH_BYPASSED", "17 bytes hits auth_flag");
    CHECK(std::string(sandbox_verdict(20)) == "AUTH_BYPASSED", "20 bytes still auth_flag");
    CHECK(std::string(sandbox_verdict(21)) == "CANARY_SMASHED", "21 bytes hits the canary");
    CHECK(std::string(sandbox_verdict(25)) == "RETURN_HIJACKED", "25 bytes hits saved_ret");
}
