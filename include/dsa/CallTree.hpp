#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace stackflow {

struct CallNode {
    std::string func_name;
    uintptr_t address = 0;
    bool is_hijacked_edge = false;
    std::string edge_note;
    std::vector<CallNode*> children;

    CallNode(std::string name, uintptr_t addr, bool hijacked, std::string note)
        : func_name(std::move(name)),
          address(addr),
          is_hijacked_edge(hijacked),
          edge_note(std::move(note)) {}
};

class CallTree {
public:
    CallTree() = default;
    ~CallTree();

    CallTree(const CallTree&) = delete;
    CallTree& operator=(const CallTree&) = delete;

    CallNode* set_root(const std::string& func_name,
                       uintptr_t address,
                       const std::string& edge_note = "");

    // Returns nullptr if parent is nullptr and a root already exists;
    // callers must always pass an explicit parent in that case.
    CallNode* add_call(CallNode* parent,
                       const std::string& func_name,
                       uintptr_t address,
                       bool is_hijacked_edge = false,
                       const std::string& edge_note = "");

    CallNode* find_function(const std::string& func_name) const;
    std::string render_ascii() const;

    const CallNode* root() const noexcept { return root_; }
    size_t node_count() const noexcept { return node_count_; }
    size_t dfs_visits() const noexcept { return dfs_visits_; }

    void clear();

private:
    void delete_subtree(CallNode* node);
    CallNode* dfs_find(CallNode* node, const std::string& func_name) const;
    void dfs_render(const CallNode* node,
                    const std::string& prefix,
                    bool is_last,
                    bool is_root,
                    std::string& out) const;

    CallNode* root_ = nullptr;
    size_t node_count_ = 0;
    mutable size_t dfs_visits_ = 0;
};

}  // namespace stackflow
