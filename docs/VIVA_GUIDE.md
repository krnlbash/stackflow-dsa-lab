# Classroom Presentation & Viva Guide — StackFlow DSA Lab

## Part 1: 4-Person Projector Demo Script (8–10 Minutes)

### Presenter 1 — Unit Tests (`make test`) & Pure DSA Walkthrough (Option 6) (2.5 mins)
- Run `make all && make test` to show all 5 custom DSA test suites printing `[PASS]` across boundary and empty/underflow edge cases.
- Launch `setarch $(uname -m) -R ./bin/dsa_lab` and run **Option `[6] Pure DSA Operations & Pointer Trace`** first (zero child processes) to walk through `FixedArray`, `ExecQueue`, `CallStack`, `SnapshotList`, and `CallTree` pointer transitions and Big-O complexities live.
- Run `make check-mitigations` to show `readelf` verifying `__stack_chk_fail` and `ET_DYN` PIE on `bin/fixed_stack` versus their absence on `bin/vuln_stack` and `bin/ret2win_lab`.

### Presenter 2 — POSIX Isolation & Stack Overflow Comparison (Options 1 / 2) (2.5 mins)
- Explain why `bin/dsa_lab` uses `fork()`, `pipe()`, `dup2()`, `execv()`, and `waitpid()` instead of running `strcpy`/`memcpy` in-process: a child `SIGSEGV` crashes only the child virtual memory space while the parent lab logs telemetry.
- Select `[2] Module 1` (or `[1] Full Automated Demo`) and walk through the 5 escalating payloads (`9B`, `15B`, `20B`, `24B`, `72B`):
  - At `20B`, highlight `auth_flag` changing from `0x00000000` to `0x41414141` (`AUTH_BYPASSED`) in `vuln_stack`.
  - At `24B`, highlight `canary_guard` changing from `0xcafebabe` to `0x41414141` (`OVERFLOW_CORRUPTED`).
  - At `72B`, point out `SIGSEGV (11)` in `vuln_stack`, contrasted with `fixed_stack` rejecting index `>= 16` via `FixedArray<char, 16>::write_checked()` (`BLOCKED_BY_BOUNDS_CHECK`, exit code `2`).

### Presenter 3 — Doubly-Linked List (`SnapshotList`) History Browser (Option 3) (2 mins)
- Select `[3] Interactive Snapshot History Browser`.
- Demonstrate `O(1)` `next` (`n`) and `prev` (`p`) cursor navigation across recorded `FrameSnapshot` nodes, then press `f` (`find_first_corruption()`) to demonstrate `O(n)` linear scan jumping directly to the first corrupted frame.

### Presenter 4 — `CallStack`, `ExecQueue`, `CallTree` & `ret2win` (Option 4 & 5) (2.5 mins)
- Select `[4] Module 2: Control-Flow Hijacking ret2win`.
- Point to the `--probe` output showing `packet_buf[0]`, `RBP`, `orig_RIP`, `privileged_target`, and `RIP_OFFSET`.
- Show `CallStack` before vs. after `apply_overflow_to_top()`, the FIFO `ExecQueue<InstructionEvent>` CPU replay (`CALL -> MEMCPY -> LEAVE -> RET -> SYSCALL`), and the `CallTree` DFS ASCII graph showing `[HIJACKED EDGE] privileged_target`.
- Finish with `[5]` to display live runtime operation counts across all 5 custom DSAs.

---

## Part 2: 10 Technical Viva Q&As

**Q1. Why do buffer writes corrupt variables declared *after* the buffer even though the x86_64 stack grows downward?**  
Stacks grow downward toward lower addresses when frames are pushed, but arrays and sequential memory writes (`strcpy`, `memcpy`) increment indices upward toward higher addresses (`+0x00 -> +0x10 -> +0x14 -> RBP -> RIP`).

**Q2. Why did you implement all five DSAs from scratch instead of wrapping `std::stack`, `std::queue`, or `std::list`?**  
To demonstrate raw pointer node management, non-copyable RAII ownership (`= delete` copy constructor and copy assignment operator + explicit destructor, preventing leaks and double-frees), and instrumentation of exact operation counters (`bounds_checks_`, `push_count_`, `traversal_ops_`, `dfs_visits_`).

**Q3. How does `FixedArray<T, N>` guarantee `O(1)` protection against buffer overflows?**  
Every `write_checked(index, value)` checks `index >= N` in constant time before writing to `data_[index]`, returning `false` on out-of-bounds indices instead of touching adjacent stack memory.

**Q4. Why does `SnapshotList` delete its copy constructor and copy assignment operator?**  
Each `SnapshotNode` is heap-allocated via `new` and linked with raw `prev`/`next` pointers. A default shallow copy would duplicate pointers and cause a double-free in `~SnapshotList()`. Deleting copy operations enforces unique ownership.

**Q5. How does `-fstack-protector-strong` protect `bin/fixed_stack` even if a C-level bug occurred?**  
GCC inserts a random per-process guard word (from TLS `fs:0x28` on `x86_64`) between local arrays and `saved RBP`/`saved RIP`, checking it before `ret` and calling `__stack_chk_fail` if altered.

**Q6. What does `-D_FORTIFY_SOURCE=2` add on top of `-O2`?**  
It enables compile-time and runtime length-checked replacements (`__strcpy_chk`, `__memcpy_chk`) for standard C string/memory functions whenever the compiler can determine destination object sizes.

**Q7. Why is `privileged_target()` marked `__attribute__((force_align_arg_pointer))`?**  
Control-flow hijacking via `RET` can enter `privileged_target()` with an 8-byte-misaligned `RSP`. That attribute forces GCC to align `RSP` to 16 bytes on entry so SSE instructions inside `glibc` `printf()` do not fault.

**Q8. Why does `targets/ret2win_lab.cpp` decode hex payloads and use `memcpy` instead of `strcpy`?**  
64-bit `x86_64` non-PIE text addresses (e.g., `0x0000000000401186`) contain leading `0x00` null bytes. `strcpy` stops at the first `0x00`, whereas `memcpy` copies raw decoded bytes including nulls.

**Q9. How does `Harness::run_binary()` catch `SIGSEGV` without crashing `bin/dsa_lab`?**  
`fork()` isolates the target in a separate child process space; `waitpid()` inspects `WIFSIGNALED(status)` and `WTERMSIG(status)` to record `SIGSEGV (11)` as structured snapshot telemetry.

**Q10. Why do we pass `setarch $(uname -m) -R` when running live classroom demos?**  
`setarch -R` disables Linux ASLR for that process tree so stack addresses (`ADDR_BUFFER`, `FRAME_RBP`) remain deterministic and easy for students to compare across runs on the projector.
