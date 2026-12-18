#pragma once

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

}  // namespace stackflow
