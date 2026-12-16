# Presentation & Viva Guide — StackFlow DSA Lab

This project is a **Data Structures & Algorithms** project. The star of the viva is the **four data structures you built from scratch**; the buffer-overflow demo is the interesting thing you *use them for*. Keep that framing: you are DSA students showing data structures, not exploit developers.

---

## Part 1 — Demo Script for 4 Presenters (12–14 minutes)

Build and run the lab:

```bash
make all && make test
make run        # or: ./bin/dsa_lab
```

Everything runs in one process, so nothing can crash during the demo.

### Presenter 1 (Abdullah) — Intro, FixedArray & the Overflow Demo · ~4 min
- Open with the framing: this is a **Data Structures & Algorithms project** — four structures built from scratch; the security demo is what we *use* them for.
- Run `make test` first and point out all four suites print `[PASS]`.
- In the lab, pick **`[4] Pure Data-Structure Walkthrough`** and narrate `FixedArray<char, 8>`: contiguous storage; `write_checked(8, ...)` is rejected because `8 >= 8`. **This one bounds check is the hero of the demo.**
- Then pick **`[2] Buffer Overflow Demo`** and walk the escalating inputs:
  - **9B / 15B** — fits inside the 16-byte buffer; everything stays `INTACT`.
  - **20B** — overflows into `auth_flag` (`0x00000000` → `0x41414141`).
  - **24B** — also overwrites `canary_guard` (`0xCAFEBABE` → `0x41414141`).
  - In every case the bounds-checked version says `BLOCKED_BY_BOUNDS_CHECK` — the `FixedArray` check stops the write at index 16.

### Presenter 2 (Sanan) — CallStack (LIFO) · ~2.5 min
- Stay on the **`[4]`** walkthrough and take `CallStack`:
  - Push three frames, pop them in reverse order (**LIFO**; `O(1)` push/pop via a single `top_` pointer).
  - Explain it is a singly-linked stack: each push makes a new node point at the old top; each pop moves `top_` and deletes the old node.
- Mention the build: plain C++17, one `Makefile`, `make test` runs the unit tests, GitHub Actions runs them on every push (the green CI badge).

### Presenter 3 (Salman) — SnapshotList (Doubly-Linked List) · ~3 min
- Stay on **`[4]`** and take `SnapshotList`:
  - A **doubly-linked list**; step the cursor forward and backward (`prev` pointers make `step_backward()` `O(1)`), then scan for the first corrupted frame (`O(n)`).
- Then pick **`[3] Snapshot History Browser`** to show that same list live: `n` / `p` move the cursor forward and back, `f` jumps to the first corrupted frame (`O(n)` scan).
- Note the copy operations are deleted so the raw node pointers can't be double-freed.

### Presenter 4 (Faizan) — ExecQueue (FIFO), Telemetry & Wrap-up · ~3 min
- Stay on **`[4]`** and take `ExecQueue`: three events enqueued at the rear, dequeued from the front (**FIFO**; `O(1)` via `front_` / `rear_` pointers).
- Close on **`[5] Telemetry Table`** — the live operation counts and Big-O for all four structures — tying the security demo back to the data structures the project is really about.
- One-line wrap-up: an unchecked copy overwrites whatever sits next to the buffer; one `O(1)` bounds check stops it. Then lead into Q&A.

---

## Part 2 — Who Owns What (so everyone can answer anything)

Each person "owns" one structure, **but** all four should be able to answer the basic DSA questions, because that is what the course is about.

| Presenter | Owns | Must be able to explain cold |
|---|---|---|
| 1 (Abdullah) | `FixedArray` | The bounds check, and how the overflow demo works (unchecked vs checked copy) |
| 2 (Sanan) | `CallStack` | LIFO, `O(1)` push/pop via `top_`, the linked-node design |
| 3 (Salman) | `SnapshotList` | Doubly-linked, forward/back in `O(1)`, `find_first_corruption` (`O(n)`), why copies are deleted |
| 4 (Faizan) | `ExecQueue` | FIFO, `O(1)` via `front_`/`rear_`, and the telemetry counters |

---

## Part 3 — Viva Questions & Answers

*Rough ownership: **Q1, Q2 → P1** · **Q3 → P2** · **Q4, Q5 → P3** · **Q6 → P4** · **Q7–Q9 (security) → P1/P3**. But everyone should know all four structures and their Big-O cold — that is the core of the course.*

### Data Structures (the core of the viva)

**Q1. Why did you build the four structures yourself instead of using `std::stack`, `std::queue`, and `std::list`?**
Because the course is about understanding how these structures work internally — allocating nodes with `new`, linking them with pointers, and freeing them in the destructor. Using the STL would hide exactly the part we are being tested on.

**Q2. Why is `FixedArray`'s bounds check `O(1)`?**
`write_checked` does one comparison, `index >= N`, before writing. No loop, so it is constant time — and that single check is what blocks the overflow.

**Q3. Why is `CallStack` push/pop `O(1)`?**
We keep a single `top_` pointer. Push makes a new node point to the old top and moves `top_`; pop reads `top_`, moves it to `top_->next`, and deletes the old node. Neither one loops, so both are constant time.

**Q4. Why did you use a doubly-linked list for `SnapshotList` instead of a singly-linked list?**
We need to step **backward** as well as forward through the history. With a singly-linked list, going back one node would mean walking from the head again — `O(n)`. With `prev` pointers, `step_backward()` is `O(1)`.

**Q5. What is the Big-O of `find_first_corruption()` and why?**
`O(n)`. In the worst case (no corruption, or the corrupted frame is last) it walks every node of the list once from the head.

**Q6. Why does `ExecQueue` keep both a `front_` and a `rear_` pointer?**
`dequeue` removes from the front and `enqueue` adds at the rear. Keeping a `rear_` pointer means we don't have to walk to the end of the list to add — enqueue stays `O(1)`.

**Q7. Why do `SnapshotList` and the queue delete their copy constructor and copy assignment?**
The nodes are raw heap pointers. If the object were copied, both copies would point at the same nodes, and both destructors would `delete` them — a double-free. Deleting the copy operations makes the compiler stop that at compile time.

### The Security Demo

**Q8. In one sentence, why does the unchecked copy overflow?**
It copies one byte per character with no check that the index stays inside the 16-byte buffer, so an input longer than 16 bytes keeps writing into the variables stored right after it (`auth_flag`, then `canary_guard`).

**Q9. How does the bounds-checked version stop the overflow?**
It stores the buffer in `FixedArray<char, 16>` and copies with `write_checked(i, c)`, which returns `false` the moment `i >= 16`. That one `O(1)` comparison stops the write before it leaves the buffer. The overflow demo runs entirely in one process and is kept small on purpose, so it is safe to run and never crashes.

---

## Part 4 — "Explain this code" prompts

If the examiner points at a file, here is where to look:

| They point at | Say this, then show |
|---|---|
| `FixedArray::write_checked` | "One `if (index >= N) return false;` — that's the whole bounds check." [FixedArray.hpp](../include/dsa/FixedArray.hpp) |
| `CallStack::push_frame` / `pop_frame` | Draw the `top_` pointer moving. [CallStack.cpp](../src/dsa/CallStack.cpp) |
| `SnapshotList::step_backward` | Point at the `prev` pointer. [SnapshotList.cpp](../src/dsa/SnapshotList.cpp) |
| `ExecQueue::enqueue` | `front_` / `rear_` pointers; the empty-queue special case. [ExecQueue.cpp](../src/dsa/ExecQueue.cpp) |
| `targets/vuln_stack.cpp` | The unchecked copy loop into `ctx.buffer`. [vuln_stack.cpp](../targets/vuln_stack.cpp) |
| `targets/fixed_stack.cpp` | The same loop, but every write goes through `write_checked`. [fixed_stack.cpp](../targets/fixed_stack.cpp) |

**Golden rule:** if you don't know something, say what you *do* know and offer to show the code, rather than inventing detail. Examiners reward honesty and a clear grip on the data structures.
