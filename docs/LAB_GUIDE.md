# StackFlow Lab Guide

A worksheet for using the lab as a teaching session. It works for self-study or
as an assignable lab. Students fill in the blanks; the **answer key** is at the
end. Estimated time: 45-60 minutes.

> Build and launch first: `make && make run`. Menu options are written like
> **[7]**. The sandbox is **[9]**.

---

## Part A - Warm up (10 min)

1. Open **[7] Learn mode** and read lessons **A1 (Stack Buffer Overflow)** and
   **A3 (Use-After-Free)** end to end.
2. In your own words, one sentence each:
   - A buffer overflow is: ________________________________________________
   - A use-after-free is: _________________________________________________

## Part B - Observe the attacks (10 min)

3. Open **[1] Attack catalogue**. How many weakness classes are **Critical**? ____
4. Open **[2] Run all scenarios**. For each scenario the vulnerable build is
   breached and the hardened build is blocked. Write the verdict token the
   **vulnerable** build printed for:
   - A1 Stack overflow: ________________
   - A5 Integer overflow: ________________
   - A7 Return-address overwrite: ________________

## Part C - Sandbox experiments (15 min)

Open **[9] Memory sandbox**. It writes N bytes of `'A'` into a 16-byte buffer and
shows which neighbours get corrupted. Find the smallest N that first corrupts
each field:

5. Smallest N that writes past the buffer at all (first byte of `auth_flag`): ____
6. Smallest N that reaches the `canary`: ____
7. Smallest N that reaches the `saved_ret` (return address): ____
8. At N = 16, what is the verdict? ______________  Why is 16 safe but 17 not?
   _______________________________________________________________________
9. For every N you tried, what did the **hardened copy** do? ____________________

## Part D - Test yourself (5 min)

10. Open **[8] Spot the bug**. Record your score: ____ / 8.
    Note any question you got wrong and the reason given.

## Part E - Short answer (10 min)

11. Why is `write_checked` O(1) and not O(n)? _________________________________
12. The `SnapshotList` deletes its copy constructor. Which weakness class does
    that design choice help prevent, and why? ________________________________
13. A size is computed as `count * size` in 32-bit arithmetic and then passed to
    `malloc`. Explain in two sentences how that becomes a heap overflow.
    _______________________________________________________________________
14. Name three mitigations that make A7 (return-address overwrite) hard on a
    modern Linux system. __________________________________________________

## Extension (optional)

15. Open `poc/` and run `make asan CC=clang`, then `./bin/poc_use_after_free`.
    Read the AddressSanitizer report: which three source lines does it point to,
    and what does each one represent (allocate / free / use)?

---

## Answer key

- **2.** Overflow: writing more data than a buffer holds, so it spills into
  adjacent memory. UAF: using a pointer after the memory it points to was freed.
- **3.** Three Critical: A1, A3, A7.
- **4.** A1 `AUTH_BYPASSED`; A5 `UNDERSIZED_ALLOC`; A7 `RIP_HIJACKED`.
- **5.** N = 17 (buffer is indices 0..15, so index 16 = `auth_flag` is written at
  the 17th byte).
- **6.** N = 21 (canary is bytes 20..23).
- **7.** N = 25 (saved_ret is bytes 24..31).
- **8.** N = 16 -> `INTACT`. 16 bytes fill indices 0..15 exactly; the 17th byte
  (index 16) is the first that lands outside the buffer.
- **9.** `BLOCKED` every time: `write_checked` accepts at most 16 bytes and
  rejects the rest, so neighbours are never touched.
- **11.** `write_checked` does one comparison (`index >= N`) and one assignment,
  regardless of array size - constant work, so O(1).
- **12.** Double free (CWE-415) / use-after-free (CWE-416). Deleting the copy
  constructor stops two objects from owning the same nodes, so a node is never
  freed twice.
- **13.** The 32-bit product wraps around to a small number, so `malloc` returns
  a tiny buffer. The code then writes the full (huge) amount of data into it,
  overflowing the heap.
- **14.** Stack canary (`-fstack-protector`), non-executable stack (NX/DEP), and
  address randomisation (ASLR with PIE). (FORTIFY_SOURCE and CFI also count.)
- **15.** `use_after_free.c:6` allocate (malloc), `:8` free, `:10` use (the write
  through the dangling pointer).
