# Data Structure Design

Five containers, all implemented from scratch (no STL containers do the work).
Each lists its invariants and the complexity of its operations.

## 1. `FixedArray<T, N>` — contiguous fixed array

Header-only (`include/dsa/FixedArray.hpp`).

- **Invariant:** storage is exactly `N` elements; `write_checked`/`at_checked`
  never touch an index `>= N`.
- **Operations:**
  - `write_checked(i, v)` — **O(1)**, returns false for `i >= N`.
  - `at_checked(i)` — **O(1)**, throws `std::out_of_range` for `i >= N`.
  - `write_unchecked(i, v)`, `raw_ptr()` — intentionally unsafe, used to model
    C-style indexing in the vulnerable paths.
- **Role:** the bounds-checked buffer behind A1 (overflow) and A2 (off-by-one).

## 2. `CallStack` — linked LIFO stack

- **Invariant:** `top_` points to the most recently pushed frame; `size_` equals
  the node count.
- **Operations:** `push_frame` / `pop_frame` / `peek` — all **O(1)** via a single
  `top_` pointer and singly-linked nodes, so depth is unbounded with no resizing.
- **Role:** models the chain of activation records for A7 (return-address
  overwrite); each `StackFrame` carries a `saved_rip` (return address).

## 3. `SnapshotList` — doubly-linked list

- **Invariant:** `head_`/`tail_` bound the list; every node's `prev`/`next` are
  consistent; copy operations are `= delete` (RAII ownership, no double free).
- **Operations:**
  - `append` — **O(1)** at the tail.
  - `step_forward` / `step_backward` — **O(1)** via `prev`/`next` (the reason it is
    doubly-linked).
  - `find_first_corruption` — **O(n)** scan from the head.
- **Role:** a browsable history of results; demonstrates why `prev` pointers make
  backward traversal O(1) instead of O(n).

## 4. `ExecQueue<T>` — linked FIFO queue

Template with explicit instantiation (`src/dsa/ExecQueue.cpp`).

- **Invariant:** `front_` is the oldest element, `rear_` the newest; `size_`
  tracks the count; copies are `= delete`.
- **Operations:** `enqueue` (at `rear_`) / `dequeue` (at `front_`) — both **O(1)**
  because of the tail pointer.
- **Role:** ordered feed of test inputs / events; its capacity arithmetic frames
  A5 (integer overflow to undersized allocation).

## 5. `AttackTree` — N-ary (general) tree

- **Invariant:** each node owns its children via `unique_ptr`, so the tree frees
  itself and cannot be copied by accident; any node may have any number of
  children (not a binary tree).
- **Operations:** `node_count` / `leaf_count` / `depth` — **O(n)** depth-first
  walks; `render` — O(n) pretty-print.
- **Role:** models the attack surface (process → memory region → weakness class);
  the same tree printed by menu option 5 and documented in the threat model.

## Complexity summary

| Structure | Insert | Access / step | Search | Notes |
|-----------|--------|---------------|--------|-------|
| `FixedArray<T,N>` | O(1) | O(1) indexed | O(n) | bounds-checked write is the fix |
| `CallStack` | O(1) push | O(1) peek | — | single `top_` pointer |
| `SnapshotList` | O(1) append | O(1) step | O(n) scan | doubly-linked |
| `ExecQueue<T>` | O(1) enqueue | O(1) dequeue | — | `front_` + `rear_` pointers |
| `AttackTree` | O(1) add child | O(n) walk | O(n) | N-ary, `unique_ptr` ownership |
