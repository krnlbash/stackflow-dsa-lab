#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace stackflow {

// One multiple-choice item for the spot-the-bug quiz.
struct ChallengeItem {
    std::string snippet;       // short code sample (may span lines)
    bool vulnerable;           // the correct answer: is this code exploitable?
    std::string cwe;           // CWE id when vulnerable, empty when safe
    std::string explanation;   // why, in one or two plain sentences
};

// The quiz question bank (also validated by the unit tests).
std::vector<ChallengeItem> challenge_items();

// Interactive, paced teaching walkthrough of every weakness class.
void run_learn_mode();

// Interactive "vulnerable or safe?" quiz with a score.
void run_challenge_mode();

// Hands-on sandbox: the student chooses a write length into a 16-byte guarded
// frame and sees exactly which adjacent fields get corrupted.
void run_sandbox_mode();

// What an n-byte unchecked write into a 16-byte GuardedFrame corrupts.
// Exposed for unit testing the boundary logic.
const char* sandbox_verdict(std::size_t n);

}  // namespace stackflow
