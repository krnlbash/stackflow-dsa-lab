# Presentation & Viva Guide — StackFlow DSA Lab

This project is a **Data Structures & Algorithms** project. The star of the viva is the **five data structures you built from scratch**; the buffer-overflow demo is the interesting thing you *use them for*. Keep that framing: you are DSA students showing data structures, not exploit developers.

---

## Part 1 — Demo Script for 4 Presenters (12–14 minutes)

Run the lab with stable addresses so the numbers don't change between runs:

```bash
make all && make test
setarch $(uname -m) -R ./bin/dsa_lab
```

### Presenter 1 — Intro & Linear Structures: Array, Stack, Queue (Option 4) · ~3 min
- Open with the framing: this is a **Data Structures & Algorithms project** — five structures built from scratch; the security demo is what we *use* them for.
- Run `make test` first and point out all five suites print `[PASS]`.
- In the lab, pick **`[4] Pure Data-Structure Walkthrough`** and narrate the first three (the linear structures):
  - `FixedArray<char, 8>` — contiguous storage; `write_checked(8, ...)` is rejected because `8 >= 8`. (This one bounds check is the hero of Presenter 3's demo.)
  - `CallStack` — push three frames, pop them in reverse order (**LIFO**; `O(1)` push/pop via a single `top_` pointer).
  - `ExecQueue` — three events enqueued at the rear, dequeued from the front (**FIFO**; `O(1)` via `front_` / `rear_` pointers).

### Presenter 2 — Linked & Tree Structures: List, Tree + History Browser (Options 4 & 3) · ~3.5 min
- Stay on the **`[4]`** walkthrough and take the two pointer-heavy structures:
  - `SnapshotList` — a **doubly-linked list**; step the cursor forward and backward (`prev` pointers make `step_backward()` `O(1)`), then scan for the first corrupted frame (`O(n)`).
  - `CallTree` — an **N-ary tree** (`vector<CallNode*> children`); show the ASCII call graph and a pre-order **DFS** lookup of a function by name.
- Then pick **`[3] Snapshot History Browser`** to show that same doubly-linked list live: `n` / `p` move the cursor forward and back, `f` jumps to the first corrupted frame (`O(n)` scan).

### Presenter 3 — The Buffer Overflow in Action (Option 2) · ~3 min
- Pick **`[2] Buffer Overflow & Stack-Protector Comparison`**.
- Explain that each input is run twice: once against `vuln_stack` (unchecked `strcpy`) and once against `fixed_stack` (Presenter 1's `FixedArray` bounds check).
- Walk through the five escalating inputs:
  - **9B / 15B** — fits inside the 16-byte buffer; everything stays `INTACT`.
  - **20B** — overflows into `auth_flag` (`0x00000000` → `0x41414141`).
  - **24B** — also overwrites `canary_guard` (`0xCAFEBABE` → `0x41414141`).
  - **72B** — overwrites the saved return address → `vuln_stack` crashes with `SIGSEGV (11)`.
  - In every case, `fixed_stack` says `BLOCKED_BY_BOUNDS_CHECK` and exits cleanly (exit code 2).

### Presenter 4 — Defences, Telemetry & Wrap-up (Option 5 + terminal) · ~3 min
- In a terminal, run `make check-mitigations` to show `fixed_stack` has a **stack canary** (and PIE) while `vuln_stack` does not.
- Explain the two safety nets that let the demo run cleanly: each target runs in its own child process (`fork`), so a crash is contained in the child; and `setarch -R` turns off ASLR just for this run so the addresses stay stable on the projector.
- Raise the **`input_len` corruption** story (Q15) as your own "gotcha": the 72-byte input ran past the buffer and overwrote the program's *own* length variable — exactly why unchecked copies are dangerous.
- Close on **`[5] Telemetry Table`** — the live operation counts and Big-O for all five structures — tying the security demo back to the data structures the project is really about, then lead into Q&A.

---

## Part 2 — Who Owns What (so everyone can answer anything)

Each person should be the "owner" of their part, **but** all four should be able to answer the basic DSA questions, because that is what the course is about.

| Presenter | Must be able to explain cold |
|---|---|
| 1 | `FixedArray` (bounds check), `CallStack` (LIFO, `O(1)`), `ExecQueue` (FIFO, `O(1)`) — plus the one-line framing of the project |
| 2 | `SnapshotList` (doubly-linked, forward/back, `find_first_corruption`), `CallTree` (N-ary, DFS, safe deletion), and why the copy operations are deleted |
| 3 | How `strcpy` overflows the buffer; the escalation; why `vuln_stack` crashes and `fixed_stack` doesn't |
| 4 | Stack canary + PIE, `fork` crash isolation, ASLR / `setarch`, the telemetry counters, and the `input_len` corruption story |

---

## Part 3 — Viva Questions & Answers

*Rough ownership: **Q1–Q2, Q4 → P1** · **Q3, Q5–Q8 → P2** · **Q9–Q11 → P3** · **Q12–Q15 → P4**. But everyone should know all five structures and their Big-O cold — that is the core of the course.*

### Data Structures (the core of the viva)

**Q1. Why did you build the five structures yourself instead of using `std::stack`, `std::queue`, and `std::list`?**
Because the course is about understanding how these structures work internally — allocating nodes with `new`, linking them with pointers, and freeing them in the destructor. Using the STL would hide exactly the part we are being tested on.

**Q2. Why is `CallStack` push/pop `O(1)`?**
We keep a single `top_` pointer. Push makes a new node point to the old top and moves `top_`; pop reads `top_`, moves it to `top_->next`, and deletes the old node. Neither one loops, so both are constant time.

**Q3. Why did you use a doubly-linked list for `SnapshotList` instead of a singly-linked list?**
We need to step **backward** as well as forward through the history. With a singly-linked list, going back one node would mean walking from the head again — `O(n)`. With `prev` pointers, `step_backward()` is `O(1)`.

**Q4. Why does `ExecQueue` keep both a `front_` and a `rear_` pointer?**
`dequeue` removes from the front and `enqueue` adds at the rear. Keeping a `rear_` pointer means we don't have to walk to the end of the list to add — enqueue stays `O(1)`.

**Q5. What makes `CallTree` an N-ary tree, and how do you search it?**
Each node holds a `std::vector<CallNode*> children`, so a function can have any number of callees (not just two like a binary tree). We search with a pre-order **DFS**: check the node, then recurse into each child. Worst case it visits every node, so it's `O(V)`.

**Q6. How do you free a tree without leaking memory?**
In the destructor we call `delete_subtree`, which recursively deletes all of a node's children **first**, then the node itself (post-order). That guarantees we never delete a parent before its children.

**Q7. Why do `SnapshotList` and the others delete their copy constructor and copy assignment?**
The nodes are raw heap pointers. If the object were copied, both copies would point at the same nodes, and both destructors would `delete` them — a double-free (a crash/undefined behaviour). Deleting the copy operations makes the compiler stop that at compile time.

**Q8. What is the Big-O of `find_first_corruption()` and why?**
`O(n)`. In the worst case (no corruption, or the corrupted frame is last) it walks every node of the list once from the head.

### The Security Demo

**Q9. In one sentence, why does `vuln_stack` overflow?**
`strcpy` copies until it hits a `\0` with no length check, so an input longer than the 16-byte buffer keeps writing into the variables stored right after it.

**Q10. The stack grows *downward*, so why does the overflow hit variables placed *after* the buffer?**
Two different directions. The stack grows downward when functions are *called*, but writing *one array* goes upward: `buffer[0]`, `buffer[1]`, … toward higher addresses. The overflow follows the array, so it runs into `auth_flag` and `canary_guard`, which sit at higher addresses than the buffer.

**Q11. How does `fixed_stack` stop the overflow?**
It stores the buffer in `FixedArray<char, 16>` and copies with `write_checked(i, c)`, which returns `false` the moment `i >= 16`. That one `O(1)` comparison stops the write before it leaves the buffer.

**Q12. What is a stack canary, and how does `make check-mitigations` show it?**
A stack canary is a known value the compiler places between local buffers and the saved return address; before returning, the program checks it is unchanged, and aborts if it was overwritten. `make check-mitigations` uses `readelf` to show the `__stack_chk_fail` symbol is present in `fixed_stack` (built with `-fstack-protector-strong`) and absent in `vuln_stack` (built with `-fno-stack-protector`).

**Q13. Why run each test in a separate process with `fork()`?**
So a crash is contained. The overflow happens in the child process; when the child dies from `SIGSEGV`, the parent (`waitpid`) just records the signal number and carries on. If we ran the overflow in our own process, the first crash would end the whole lab.

**Q14. Why use `setarch $(uname -m) -R` in the demo?**
It turns off ASLR (address randomisation) for that run, so the printed addresses stay the same each time and are easier to compare on the projector. It is only for a clean demo, not part of the overflow itself.

**Q15. Did the overflow ever corrupt a variable you didn't plan for? (good point to raise yourselves)**
Yes. The 72-byte input is long enough to run past the buffer, `auth_flag`, and `canary_guard` and keep going — far enough to overwrite the vulnerable program's own `input_len` local variable. At first that made the *reported* input length print as a nonsensical `4702111234474983745`, which is simply `0x4141414141414141` — eight `A` (`0x41`) bytes. That is a textbook demonstration of the real danger: an overflow corrupts **whatever** happens to sit next to the buffer in memory, not only the variables you set out to show. We then changed the lab so the displayed length always comes from the harness (which already knows the true size it sent), while the byte map still shows the corruption clearly. Takeaway line for the viva: *"the length looked absurd because the overflow had overwritten the length variable itself — that's exactly why unchecked copies are dangerous."*

---

## Part 4 — "Explain this code" prompts

If the examiner points at a file, here is where to look:

| They point at | Say this, then show |
|---|---|
| `FixedArray::write_checked` | "One `if (index >= N) return false;` — that's the whole bounds check." [FixedArray.hpp](../include/dsa/FixedArray.hpp) |
| `CallStack::push_frame` / `pop_frame` | Draw the `top_` pointer moving. [CallStack.cpp](../src/dsa/CallStack.cpp) |
| `SnapshotList::step_backward` | Point at the `prev` pointer. [SnapshotList.cpp](../src/dsa/SnapshotList.cpp) |
| `ExecQueue::enqueue` | `front_` / `rear_` pointers; the empty-queue special case. [ExecQueue.cpp](../src/dsa/ExecQueue.cpp) |
| `CallTree::dfs_find` / `delete_subtree` | Recursion over `children`. [CallTree.cpp](../src/dsa/CallTree.cpp) |
| `targets/vuln_stack.cpp` | The unchecked `strcpy(ctx.buffer, input)`. [vuln_stack.cpp](../targets/vuln_stack.cpp) |
| `Harness::run_binary` | `pipe` → `fork` → `execv` in the child, `waitpid` in the parent. [Harness.cpp](../src/core/Harness.cpp) |

**Golden rule:** if you don't know something, say what you *do* know and offer to show the code, rather than inventing detail. Examiners reward honesty and a clear grip on the data structures.
