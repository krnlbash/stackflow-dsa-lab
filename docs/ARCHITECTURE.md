# Architecture Deep Dive — StackFlow DSA Lab

## 1. System V AMD64 Stack Frame Mechanics

On Linux `x86_64`, the System V AMD64 ABI establishes two opposing directions of address movement:
1. **Stack Allocation (Grows Downward)**: `CALL` decrements `RSP` by 8 and pushes `saved RIP`. A function prologue (`push rbp; mov rbp, rsp; sub rsp, N`) pushes `saved RBP` and reserves `N` bytes of local frame storage at lower virtual addresses.
2. **Buffer Writes (Grow Upward)**: Contiguous arrays (`buffer[0..15]`) and packed structs (`FrameContext`) index from low addresses toward high addresses. Writing past `buffer[15]` overwrites adjacent locals first (`auth_flag` at `+0x10`, `canary_guard` at `+0x14`), then `saved RBP` (`[RBP]`), and finally `saved RIP` (`[RBP+8]`).

### Dynamic `RIP_OFFSET` Probing (`targets/ret2win_lab.cpp`)
Because `-O0` prologue layout can include alignment padding or spilled locals, `process_packet()` uses GCC's `__builtin_frame_address(0)` to read the exact runtime `RBP` pointer:
- `saved_rip_slot = reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) + sizeof(void*)`
- `rip_offset = saved_rip_slot - reinterpret_cast<uintptr_t>(packet_buf)`

A compiler barrier (`asm volatile("" : : "r"(packet_buf) : "memory")`) ensures GCC does not optimize away the `memcpy(packet_buf, payload_data, payload_len)` write immediately before the function epilogue (`leave; ret`).

### Stack Alignment & `__attribute__((force_align_arg_pointer))`
The System V AMD64 ABI requires `RSP` to be 16-byte aligned *before* a `call` instruction (meaning 16-byte aligned + 8 upon function entry). When control is redirected via `RET` into `privileged_target()` after smashing `saved RBP` and `saved RIP`, `RSP` may be misaligned by 8 bytes, causing SSE instructions (`movaps`) inside `glibc` `printf()` to raise `SIGSEGV`. Marking `privileged_target()` with `extern "C" __attribute__((force_align_arg_pointer))` directs GCC to emit a prologue that dynamically aligns `RSP` to 16 bytes, guaranteeing reliable telemetry output before `_exit(0)`.

---

## 2. POSIX Process Isolation (`src/core/Harness.cpp`)

Executing unchecked buffer overflows inside the coordinator process would corrupt `dsa_lab`'s own stack and terminate the interactive lab on the first crash. `Harness::run_binary()` prevents this using POSIX process isolation:

1. **Pipes**: Creates two unidirectional pipes (`stdout_pipe[2]`, `stderr_pipe[2]`).
2. **`fork()`**: Spawns an isolated child process with its own virtual address space.
3. **`dup2()` & `execv()`**: In the child, redirects `STDOUT_FILENO` and `STDERR_FILENO` to the pipe write ends, closes unused descriptors, and replaces the process image with `bin/vuln_stack`, `bin/fixed_stack`, or `bin/ret2win_lab`.
4. **Signal Harvesting (`waitpid`)**: In the parent, drains both pipes to EOF and collects exit status via `WIFEXITED`/`WEXITSTATUS` or crash signal via `WIFSIGNALED`/`WTERMSIG` (such as `SIGSEGV = 11`).

---

## 3. Custom C++17 Data Structures Internals

All five structures are written from scratch without wrapping STL container adapters:

- **`FixedArray<T, N>` (`include/dsa/FixedArray.hpp`)**: Stack-resident `T data_[N]` where `O(1)` spatial bounds protection is enforced by the checked interface (`write_checked()` / `at_checked()`), while `write_unchecked()` and `raw_ptr()` are intentionally exposed to simulate raw, unchecked C-style array indexing alongside `to_bytes()` hex serialization.
- **`CallStack` (`include/dsa/CallStack.hpp`, `src/dsa/CallStack.cpp`)**: Singly-linked LIFO stack of `StackFrame` records tracking `rbp_address`, `saved_rbp`, `original_rip`, and `saved_rip`. `apply_overflow_to_top()` simulates byte-wise little-endian overwrites across `saved_rbp` and `saved_rip`.
- **`SnapshotList` (`include/dsa/SnapshotList.hpp`, `src/dsa/SnapshotList.cpp`)**: Doubly-linked list (`head_`, `tail_`, `cursor_`) using non-copyable RAII ownership (`= delete` copy constructor and copy assignment operator + explicit destructor) to prevent double-free bugs during interactive forward/backward memory timeline browsing and linear first-corruption search.
- **`ExecQueue<T>` (`include/dsa/ExecQueue.hpp`, `src/dsa/ExecQueue.cpp`)**: Template FIFO linked queue explicitly instantiated for `TestPayload` (payload dispatch) and `InstructionEvent` (CPU instruction replay).
- **`CallTree` (`include/dsa/CallTree.hpp`, `src/dsa/CallTree.cpp`)**: N-ary tree with recursive post-order destructor cleanup, pre-order DFS lookup (`find_function()`), and box-drawn ASCII call-graph rendering (`render_ascii()`) highlighting hijacked `RET` edges.
