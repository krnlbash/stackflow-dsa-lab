#include "test_util.hpp"

#include <memory>
#include <vector>

#include "core/Vulnerability.hpp"

using namespace stackflow;

// Every scenario must: succeed in its vulnerable path and be blocked in its
// hardened path. This is the core invariant of the whole lab.
void attack_tests() {
    tst::section("attack scenarios (vulnerable breaches, hardened blocks)");
    auto cat = make_attack_catalogue();
    CHECK(cat.size() == 7, "catalogue has 7 weakness classes");

    for (auto& v : cat) {
        VulnInfo in = v->info();
        AttackResult vuln = v->run_vulnerable();
        AttackResult safe = v->run_hardened();
        CHECK(vuln.breached, (in.id + " vulnerable path is breached").c_str());
        CHECK(!safe.breached, (in.id + " hardened path blocks the attack").c_str());
        CHECK(!in.cwe.empty(), (in.id + " has a CWE id").c_str());
    }
}
