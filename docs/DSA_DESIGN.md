# Data Structures & Algorithms Design Specification — StackFlow DSA Lab

Course Reference: C++17 Systems & Data Structures Semester Project  
Author: Muhammad Abdullah Maaz (`@krnlbash`)

---

## 1. Problem Statement & Motivation

Understanding how buffer overflows corrupt memory and hijack `x86_64` control flow requires tracking five distinct runtime dimensions simultaneously:
1. **Bounded Contiguous Storage (`FixedArray`)**: Demonstrating how an explicit `O(1)` index check prevents out-of-bounds stack writes, contrasted against unchecked C-style array indexing.
2. **Active Frame Tracking (`CallStack`)**: Modeling LIFO activation records (`RBP`, `saved_rbp`, `saved_rip`) as functions are entered, overflowed, and exited.
3. **Bidirectional Memory History (`SnapshotList`)**: Recording post-execution stack frame byte dumps so a user can step backward and forward across tests or scan for the first corrupted frame.
4. **Deterministic Dispatch & Replay (`ExecQueue`)**: Ordering test payloads and CPU instruction events in strict FIFO sequence.
5. **Control-Flow Visualization (`CallTree`)**: Representing normal return paths alongside hijacked `RET` edges in an N-ary call graph.

Implementing all five structures from scratch (without wrapping `std::stack`, `std::queue`, or `std::list`) exposes exact pointer updates, heap lifecycle ownership, and live operation counters (`bounds_checks_`, `push_count_`, `traversal_ops_`, `dfs_visits_`).

---

## 2. Data Structure Justification

| # | Structure | Why Chosen Over Alternatives |
|---|---|---|
| 1 | `FixedArray<T, N>` | Fixed compile-time capacity `N` places `T data_[N]` directly inside the stack frame (`SafeFrameContext`), matching C-array memory layout while adding an `O(1)` checked interface (`write_checked()` / `at_checked()`) alongside `write_unchecked()` / `raw_ptr()` for side-by-side comparison. |
| 2 | `CallStack` (Singly-Linked LIFO) | Only top-of-stack (`top_`) push, pop, and peek are needed. A linked node stack supports arbitrary call depth without vector reallocation invalidating pointers and runs in strict `O(1)` worst-case time per operation. |
| 3 | `SnapshotList` (Doubly-Linked List) | Interactive history browsing requires both `step_forward()` (`next`) and `step_backward()` (`prev`) in `O(1)` time. A singly-linked list would require `O(n)` backward re-traversal from `head_`. Non-copyable RAII ownership (`= delete` copy constructor/assignment + explicit destructor) prevents double-free errors on raw `prev`/`next` pointers. |
| 4 | `ExecQueue<T>` (Linked FIFO Queue) | Maintaining both `front_` and `rear_` pointers enables `O(1)` `enqueue()` and `O(1)` `dequeue()` without array shifting (`O(n)` on `vector::erase(begin())`) or ring-buffer resizing. |
| 5 | `CallTree` (N-ary Tree) | A function such as `main` or `process_packet` can have multiple callees and branching normal vs. hijacked return edges, which a binary tree cannot represent naturally without left-child/right-sibling encoding. |

---

## 3. Viva-Ready Pseudocode

### 3.1 `FixedArray<T, N>::write_checked(index, value)`
```text
FUNCTION write_checked(index, value):
    bounds_checks_ <- bounds_checks_ + 1
    IF index >= N THEN
        RETURN false
    END IF
    data_[index] <- value
    writes_performed_ <- writes_performed_ + 1
    RETURN true
END FUNCTION
```

### 3.2 `CallStack::push_frame(frame)` & `pop_frame(out_frame)`
```text
FUNCTION push_frame(frame):
    node <- NEW CallStackNode(frame, next = top_)
    top_ <- node
    size_ <- size_ + 1
    push_count_ <- push_count_ + 1
END FUNCTION

FUNCTION pop_frame(out_frame):
    IF top_ == NULL THEN
        RETURN false
    END IF
    doomed <- top_
    out_frame <- doomed.frame
    top_ <- doomed.next
    DELETE doomed
    size_ <- size_ - 1
    pop_count_ <- pop_count_ + 1
    RETURN true
END FUNCTION
```

### 3.3 `SnapshotList::step_forward()` & `find_first_corruption()`
```text
FUNCTION step_forward():
    IF cursor_ == NULL OR cursor_.next == NULL THEN
        RETURN false
    END IF
    cursor_ <- cursor_.next
    traversal_ops_ <- traversal_ops_ + 1
    RETURN true
END FUNCTION

FUNCTION find_first_corruption():
    cur <- head_
    WHILE cur != NULL DO
        traversal_ops_ <- traversal_ops_ + 1
        IF cur.data.is_corrupted() THEN
            cursor_ <- cur
            RETURN address of cur.data
        END IF
        cur <- cur.next
    END WHILE
    RETURN NULL
END FUNCTION
```

### 3.4 `ExecQueue<T>::enqueue(item)` & `dequeue(out_item)`
```text
FUNCTION enqueue(item):
    node <- NEW QueueNode(item, next = NULL)
    IF rear_ == NULL THEN
        front_ <- node
        rear_ <- node
    ELSE
        rear_.next <- node
        rear_ <- node
    END IF
    size_ <- size_ + 1
    total_enqueued_ <- total_enqueued_ + 1
END FUNCTION

FUNCTION dequeue(out_item):
    IF front_ == NULL THEN
        RETURN false
    END IF
    doomed <- front_
    out_item <- doomed.data
    front_ <- doomed.next
    IF front_ == NULL THEN
        rear_ <- NULL
    END IF
    DELETE doomed
    size_ <- size_ - 1
    total_dequeued_ <- total_dequeued_ + 1
    RETURN true
END FUNCTION
```

### 3.5 `CallTree::find_function(func_name)` & Post-Order `delete_subtree(node)`
```text
FUNCTION dfs_find(node, func_name):
    IF node == NULL THEN
        RETURN NULL
    END IF
    dfs_visits_ <- dfs_visits_ + 1
    IF node.func_name == func_name THEN
        RETURN node
    END IF
    FOR each child IN node.children DO
        found <- dfs_find(child, func_name)
        IF found != NULL THEN
            RETURN found
        END IF
    END FOR
    RETURN NULL
END FUNCTION

FUNCTION delete_subtree(node):
    IF node == NULL THEN
        RETURN
    END IF
    FOR each child IN node.children DO
        delete_subtree(child)
    END FOR
    DELETE node
END FUNCTION
```

---

## 4. Formal Time & Space Complexity Derivations

| Data Structure | Operation | Time | Space | Derivation Summary |
|---|---|---|---|---|
| `FixedArray<T, N>` | `write_checked`, `at_checked`, `write_unchecked` | `O(1)` | `O(N)` | Direct base-plus-offset address calculation (`data_ + index`) with one constant-time comparison (`index >= N`). |
| `FixedArray<T, N>` | `to_bytes` | `O(N)` | `O(N)` | Allocates and copies `N * sizeof(T)` contiguous bytes linearly. |
| `CallStack` | `push_frame`, `pop_frame`, `peek` | `O(1)` | `O(d)` | Single pointer dereference/update at `top_` for stack depth `d`; no traversal or resizing. |
| `SnapshotList` | `append`, `step_forward`, `step_backward` | `O(1)` | `O(n)` | Maintains direct `tail_` and `cursor_` pointers with bidirectional `prev`/`next` links across `n` snapshots. |
| `SnapshotList` | `find_first_corruption` | `O(n)` | `O(1)` aux | Worst case visits all `n` nodes sequentially from `head_` when no corruption exists or corruption is at `tail_`. |
| `ExecQueue<T>` | `enqueue`, `dequeue`, `front`, `rear` | `O(1)` | `O(n)` | `rear_` allows constant-time tail insertion; `front_` allows constant-time head removal. |
| `CallTree` | `find_function`, `render_ascii`, `clear` | `O(V)` | `O(h)` stack + `O(V)` nodes | Pre-order / post-order DFS visits each of the `V` call nodes once; recursion depth equals tree height `h`. |

---

## 5. Edge-Case Test Matrix (`tests/test_dsa.cpp`)

| Test Function | Edge Cases Verified | Expected Assertions |
|---|---|---|
| `test_fixed_array` | Indices `0`, `N - 1`, `N`, `N + 5`; `at_checked(N)`; `bounds_checks()`; `write_unchecked()` | Valid boundaries succeed; `>= N` rejected (`false`) or throws `out_of_range`; exact `bounds_checks() == 7`; raw storage reflects unchecked write. |
| `test_call_stack` | Empty `pop_frame`/`peek`/`apply_overflow_to_top`; single-frame push/pop; 3-frame LIFO order + `saved_rip` overwrite | Empty operations return `false`/`nullptr` safely; LIFO pop sequence matches reverse push order; `saved_rip == hijack_addr`. |
| `test_snapshot_list` | Empty list steps & scan; 1-node steps; 2-node clean bidirectional traversal; 2 corrupted nodes | Empty/single-node steps return `false`; clean list returns `nullptr`; multi-corruption scan stops at first bad node (`test_id == 3`). |
| `test_exec_queue` | Empty `dequeue`/`front`/`rear`; single-item cycle (`front == rear`); second full 3-item FIFO cycle | Empty operations return `false`/`nullptr`; `front`/`rear` reset cleanly on empty; strict FIFO order and accurate cumulative counters (`4`). |
| `test_call_tree` | Multi-branch N-ary tree (8 nodes); deep leaf DFS lookup; missing symbol lookup; `clear()` + destructor | `find_function("deep_checksum_leaf")` succeeds; missing symbol returns `nullptr`; `clear()` resets `root() == nullptr` and `node_count() == 0`. |
