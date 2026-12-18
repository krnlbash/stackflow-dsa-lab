#include "dsa/AttackTree.hpp"

namespace stackflow {

AttackNode* AttackNode::add_child(std::string l, std::string d) {
    children.push_back(std::make_unique<AttackNode>(std::move(l), std::move(d)));
    return children.back().get();
}

AttackTree::AttackTree() : root_(std::make_unique<AttackNode>("Process attack surface")) {
    AttackNode* stack = root_->add_child("Stack memory");
    stack->add_child("Stack buffer overflow", "CWE-121");
    stack->add_child("Off-by-one write", "CWE-193");
    stack->add_child("Saved return-address overwrite", "CWE-787");

    AttackNode* heap = root_->add_child("Heap memory");
    heap->add_child("Use-after-free", "CWE-416");
    heap->add_child("Double free", "CWE-415");
    heap->add_child("Integer overflow to undersized allocation", "CWE-190");

    AttackNode* iface = root_->add_child("Untrusted interface");
    iface->add_child("Format string", "CWE-134");
}

namespace {

std::size_t count_nodes(const AttackNode* n) {
    std::size_t total = 1;
    for (const auto& c : n->children) total += count_nodes(c.get());
    return total;
}

std::size_t count_leaves(const AttackNode* n) {
    if (n->children.empty()) return 1;
    std::size_t total = 0;
    for (const auto& c : n->children) total += count_leaves(c.get());
    return total;
}

std::size_t height(const AttackNode* n) {
    std::size_t best = 0;
    for (const auto& c : n->children) {
        std::size_t h = height(c.get());
        if (h > best) best = h;
    }
    return best + 1;
}

void render_node(const AttackNode* n, const std::string& prefix, bool last,
                 bool is_root, std::vector<std::string>& out) {
    std::string line;
    if (is_root) {
        line = n->label;
    } else {
        line = prefix + (last ? "`-- " : "|-- ") + n->label;
        if (!n->detail.empty()) line += "  [" + n->detail + "]";
    }
    out.push_back(line);

    const std::string child_prefix =
        is_root ? "" : prefix + (last ? "    " : "|   ");
    for (std::size_t i = 0; i < n->children.size(); ++i) {
        render_node(n->children[i].get(), child_prefix,
                    i + 1 == n->children.size(), false, out);
    }
}

}  // namespace

std::size_t AttackTree::node_count() const { return count_nodes(root_.get()); }
std::size_t AttackTree::leaf_count() const { return count_leaves(root_.get()); }
std::size_t AttackTree::depth() const { return height(root_.get()); }

std::vector<std::string> AttackTree::render() const {
    std::vector<std::string> out;
    render_node(root_.get(), "", true, true, out);
    return out;
}

}  // namespace stackflow
