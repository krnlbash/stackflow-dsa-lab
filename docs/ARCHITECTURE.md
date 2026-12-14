# Architecture Notes — StackFlow DSA Lab

## 1. How a Buffer Overflow Corrupts Memory

On Linux `x86_64`, local variables of a function live together in that function's **stack frame**. In `targets/vuln_stack.cpp` the layout is:

```
low address                                   high address
[ buffer[16] ][ auth_flag (4B) ][ canary_guard (4B) ] ... saved return address
```

Two directions matter here:

1. **The stack as a whole grows downward** (toward lower addresses) each time a function is called.
2. **A single array is written upward** (toward higher addresses): `buffer[0]`, then `buffer[1]`, ... That is just how array indexing works.

So when `strcpy(buffer, input)` copies an input longer than 16 bytes, it keeps writing *past* `buffer[15]` into whatever comes next in memory:

- bytes 17–20 land on `auth_flag` (it changes from `0x00000000` to `0x41414141`),
- bytes 21–24 land on `canary_guard` (from `0xCAFEBABE` to `0x41414141`),
- a long enough input eventually overwrites the **saved return address**, so the function returns to a garbage address and the program crashes with `SIGSEGV`.

`targets/fixed_stack.cpp` stores its buffer in a `FixedArray<char, 16>` and copies the input with `write_checked(i, c)`, which refuses any write where `i >= 16`. That single `O(1)` check stops the overflow before it can touch `auth_flag`.

> A small compiler barrier — `asm volatile("" : : "r"(&ctx) : "memory")` — is used in both targets so the optimizer does not delete the copy or reorder the variables we are trying to observe.

---

## 2. Running Tests in a Separate Process (`src/core/Harness.cpp`)

If the lab ran an unchecked `strcpy` on its *own* stack, the first crash would kill the whole program. Instead, `Harness::run_binary()` runs each test program in a **child process**:

1. **`pipe()`** — create two pipes so the parent can read the child's `stdout` and `stderr`.
2. **`fork()`** — create a child process with its own separate memory.
3. **`dup2()` + `execv()`** — in the child, point `stdout`/`stderr` at the pipes, then replace the child with `bin/vuln_stack` or `bin/fixed_stack`.
4. **Read the output** — the parent reads the child's output (a few short `KEY=VALUE` lines) from the pipe.
5. **`waitpid()`** — the parent waits for the child and checks how it ended:
   - `WIFEXITED(status)` → it exited normally; `WEXITSTATUS(status)` is the exit code.
   - `WIFSIGNALED(status)` → it was killed by a signal; `WTERMSIG(status)` tells us which (e.g. `SIGSEGV = 11`).

Because the overflow happens in the child, a crash there is captured as data (a signal number) instead of taking down `bin/dsa_lab`.

---

## 3. The Five Data Structures (`include/dsa`, `src/dsa`)

All five are written from scratch — no STL container adapters.

- **`FixedArray<T, N>`** — a fixed-size array `T data_[N]`. `write_checked()` / `at_checked()` test `index < N` in `O(1)` before touching memory, while `write_unchecked()` and `raw_ptr()` are kept to show what unchecked C-style indexing looks like.
- **`CallStack`** — a singly-linked LIFO stack of `StackFrame` records (function name, base pointer, saved return address). `push_frame`, `pop_frame`, and `peek` are all `O(1)`.
- **`SnapshotList`** — a doubly-linked list with `head_`, `tail_`, and a `cursor_`. The `prev`/`next` links make `step_forward()` and `step_backward()` both `O(1)`. Copy operations are deleted and the destructor frees every node, so the raw pointers cannot cause a double-free.
- **`ExecQueue<T>`** — a template FIFO queue that keeps both a `front_` and a `rear_` pointer, giving `O(1)` enqueue and dequeue. It is instantiated for `TestPayload` and `InstructionEvent`.
- **`CallTree`** — an N-ary tree where each node holds a list of child nodes. It uses a recursive destructor to free the tree, a pre-order DFS for `find_function()`, and a pre-order DFS to draw the ASCII call graph.
