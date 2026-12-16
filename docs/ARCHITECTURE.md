# Architecture Notes — StackFlow DSA Lab

## 1. How a Buffer Overflow Corrupts Memory

Local variables of a function live together in that function's **stack frame**. In `targets/vuln_stack.cpp` the layout is:

```
low address                                   high address
[ buffer[16] ][ auth_flag (4B) ][ canary_guard (4B) ] ...
```

Two directions matter here:

1. **The stack as a whole grows downward** (toward lower addresses) each time a function is called.
2. **A single array is written upward** (toward higher addresses): `buffer[0]`, then `buffer[1]`, ... That is just how array indexing works.

So when the code copies an input longer than 16 bytes into `buffer` **with no size check**, it keeps writing *past* `buffer[15]` into whatever comes next in memory:

- bytes 17–20 land on `auth_flag` (it changes from `0x00000000` to `0x41414141`),
- bytes 21–24 land on `canary_guard` (from `0xCAFEBABE` to `0x41414141`).

That is the whole point: an unchecked copy overwrites **whatever happens to sit next to the buffer**, not just the buffer itself.

`targets/fixed_stack.cpp` stores its buffer in a `FixedArray<char, 16>` and copies the input with `write_checked(i, c)`, which refuses any write where `i >= 16`. That single `O(1)` check stops the overflow before it can touch `auth_flag`.

---

## 2. Running the Demo Safely (in one process)

Both routines run **in-process** — no child processes, no exploitation:

- `run_vuln_frame(payload)` builds a small struct (`buffer[16]`, `auth_flag`, `canary_guard`, plus spare headroom), copies the input into the buffer with no bounds check, then reads back the two fields and reports what was overwritten.
- `run_fixed_frame(payload)` does the same job but copies through `FixedArray<char, 16>::write_checked`, so any write at index `>= 16` is rejected and the surrounding fields stay intact.

Both return a `FrameSnapshot` (addresses, values, raw bytes, and a status such as `INTACT`, `AUTH_BYPASSED`, `OVERFLOW_CORRUPTED`, or `BLOCKED_BY_BOUNDS_CHECK`). The demo inputs are deliberately kept well within the struct's total size, so the overflow is real and visible but **can never run off the end or crash the lab**.

The main program (`src/main.cpp`) queues the inputs with `ExecQueue`, records each result in the `SnapshotList`, and hands them to the `Visualizer` to draw.

---

## 3. The Four Data Structures (`include/dsa`, `src/dsa`)

All four are written from scratch — no STL container adapters.

- **`FixedArray<T, N>`** — a fixed-size array `T data_[N]`. `write_checked()` / `at_checked()` test `index < N` in `O(1)` before touching memory, while `write_unchecked()` and `raw_ptr()` are kept to show what unchecked C-style indexing looks like.
- **`CallStack`** — a singly-linked LIFO stack of `StackFrame` records (function name and a few fields for display). `push_frame`, `pop_frame`, and `peek` are all `O(1)`.
- **`SnapshotList`** — a doubly-linked list with `head_`, `tail_`, and a `cursor_`. The `prev`/`next` links make `step_forward()` and `step_backward()` both `O(1)`. Copy operations are deleted and the destructor frees every node, so the raw pointers cannot cause a double-free.
- **`ExecQueue<T>`** — a template FIFO queue that keeps both a `front_` and a `rear_` pointer, giving `O(1)` enqueue and dequeue. It is instantiated for `TestPayload` and `InstructionEvent`.
