#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace stackflow {

// One node in the attack-surface tree. An arbitrary number of children makes
// this an N-ary (general) tree, not a binary one.
struct AttackNode {
    std::string label;
    std::string detail;  // CWE id / note, or empty for grouping nodes
    std::vector<std::unique_ptr<AttackNode>> children;

    explicit AttackNode(std::string l, std::string d = "")
        : label(std::move(l)), detail(std::move(d)) {}

    AttackNode* add_child(std::string l, std::string d = "");
};

// N-ary tree that models the lab's attack surface:
//     Process -> {Stack, Heap, Interface} -> individual weakness classes.
// Ownership is via unique_ptr, so the whole tree frees itself with no manual
// delete and cannot be copied by accident.
class AttackTree {
public:
    AttackTree();

    AttackTree(const AttackTree&) = delete;
    AttackTree& operator=(const AttackTree&) = delete;

    AttackNode* root() const { return root_.get(); }

    std::size_t node_count() const;  // O(n) depth-first walk
    std::size_t leaf_count() const;  // O(n)
    std::size_t depth() const;       // O(n), height of the tree

    // Pretty-printed tree, one string per line.
    std::vector<std::string> render() const;

private:
    std::unique_ptr<AttackNode> root_;
};

}  // namespace stackflow
