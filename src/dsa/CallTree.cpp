#include "dsa/CallTree.hpp"

#include <iomanip>
#include <sstream>

using namespace std;

namespace stackflow {

CallTree::~CallTree() {
    clear();
}

CallNode* CallTree::set_root(const string& func_name,
                             uintptr_t address,
                             const string& edge_note) {
    clear();
    root_ = new CallNode(func_name, address, false, edge_note);
    node_count_ = 1;
    return root_;
}

CallNode* CallTree::add_call(CallNode* parent,
                             const string& func_name,
                             uintptr_t address,
                             bool is_hijacked_edge,
                             const string& edge_note) {
    if (parent == nullptr) {
        if (root_ == nullptr) {
            return set_root(func_name, address, edge_note);
        }
        return nullptr;  // caller must supply an explicit parent when root exists
    }
    CallNode* child = new CallNode(func_name, address, is_hijacked_edge, edge_note);
    parent->children.push_back(child);
    ++node_count_;
    return child;
}

// O(V) pre-order DFS function lookup.
CallNode* CallTree::find_function(const string& func_name) const {
    return dfs_find(root_, func_name);
}

CallNode* CallTree::dfs_find(CallNode* node, const string& func_name) const {
    if (node == nullptr) {
        return nullptr;
    }
    ++dfs_visits_;
    if (node->func_name == func_name) {
        return node;
    }
    for (size_t i = 0; i < node->children.size(); ++i) {
        CallNode* found = dfs_find(node->children[i], func_name);
        if (found != nullptr) {
            return found;
        }
    }
    return nullptr;
}

// O(V) pre-order DFS rendering using box-drawing characters.
string CallTree::render_ascii() const {
    if (root_ == nullptr) {
        return "(empty call tree)\n";
    }
    string out;
    dfs_render(root_, "", true, true, out);
    return out;
}

void CallTree::dfs_render(const CallNode* node,
                          const string& prefix,
                          bool is_last,
                          bool is_root,
                          string& out) const {
    if (node == nullptr) {
        return;
    }
    ++dfs_visits_;

    ostringstream oss;
    if (!is_root) {
        oss << prefix << (is_last ? "└── " : "├── ");
    }
    if (node->is_hijacked_edge) {
        oss << "[HIJACKED EDGE] ";
    }
    oss << node->func_name << " @ 0x" << hex << node->address << dec;
    if (!node->edge_note.empty()) {
        oss << " (" << node->edge_note << ")";
    }
    oss << "\n";
    out += oss.str();

    string child_prefix = prefix;
    if (!is_root) {
        child_prefix += (is_last ? "    " : "│   ");
    }
    for (size_t i = 0; i < node->children.size(); ++i) {
        const bool child_last = (i + 1 == node->children.size());
        dfs_render(node->children[i], child_prefix, child_last, false, out);
    }
}

// Post-order recursive cleanup to free children before parent.
void CallTree::delete_subtree(CallNode* node) {
    if (node == nullptr) {
        return;
    }
    for (size_t i = 0; i < node->children.size(); ++i) {
        delete_subtree(node->children[i]);
    }
    delete node;
}

void CallTree::clear() {
    delete_subtree(root_);
    root_ = nullptr;
    node_count_ = 0;
}

}  // namespace stackflow
