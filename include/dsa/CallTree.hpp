#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace std;

namespace stackflow {

struct CallNode {
    string func_name;
    uintptr_t address = 0;
    bool is_hijacked_edge = false;
    string edge_note;
    vector<CallNode*> children;

    CallNode(string name, uintptr_t addr, bool hijacked, string note)
        : func_name(move(name)),
          address(addr),
          is_hijacked_edge(hijacked),
          edge_note(move(note)) {}
};

class CallTree {
public:
    CallTree() = default;
    ~CallTree();

    CallTree(const CallTree&) = delete;
    CallTree& operator=(const CallTree&) = delete;

    CallNode* set_root(const string& func_name,
                       uintptr_t address,
                       const string& edge_note = "");

    CallNode* add_call(CallNode* parent,
                       const string& func_name,
                       uintptr_t address,
                       bool is_hijacked_edge = false,
                       const string& edge_note = "");

    CallNode* find_function(const string& func_name) const;
    string render_ascii() const;

    const CallNode* root() const noexcept { return root_; }
    size_t node_count() const noexcept { return node_count_; }
    size_t dfs_visits() const noexcept { return dfs_visits_; }

    void clear();

private:
    void delete_subtree(CallNode* node);
    CallNode* dfs_find(CallNode* node, const string& func_name) const;
    void dfs_render(const CallNode* node,
                    const string& prefix,
                    bool is_last,
                    bool is_root,
                    string& out) const;

    CallNode* root_ = nullptr;
    size_t node_count_ = 0;
    mutable size_t dfs_visits_ = 0;
};

}  // namespace stackflow
