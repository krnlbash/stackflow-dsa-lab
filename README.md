# StackFlow DSA Lab

**A C++17 learning project** that connects a Data Structures & Algorithms course to a hands-on look at how **buffer overflows** corrupt memory on Linux `x86_64`. Five data structures, all built from scratch, are used to drive and visualize a safe, isolated buffer-overflow demonstration.

[![CI](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat&logo=cplusplus)
![Platform](https://img.shields.io/badge/Platform-Linux%20x86__64-FCC624?style=flat&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

**Author:** Muhammad Abdullah Maaz ([@krnlbash](https://github.com/krnlbash)) — DSA semester project.

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [How It Fits Together](#how-it-fits-together)
4. [The Five Data Structures](#the-five-data-structures)
5. [Stack Memory Layout](#stack-memory-layout)
6. [Project Structure](#project-structure)
7. [Quick Start](#quick-start)
8. [Build & Verification Guide](#build--verification-guide)
9. [Documentation](#documentation)
10. [Educational Use Notice](#educational-use-notice)

---

## Overview

The five data structures taught in a DSA course — arrays, stacks, linked lists, queues, and trees — each play a role in a small security lab:

| DSA Concept | Our Implementation | Role in the Lab |
|---|---|---|
| Bounded array | `FixedArray<T, N>` | A buffer that checks every index before writing |
| LIFO stack | `CallStack` | Models the chain of active function call frames |
| Doubly-linked list | `SnapshotList` | Lets you step forward/back through recorded results |
| FIFO queue | `ExecQueue<T>` | Hands out test inputs in order |
| N-ary tree | `CallTree` | Draws the program's function call graph |

The lab runs each test input through **two small programs**:
- `vuln_stack` — copies input with an **unchecked** `strcpy`, so a long input overflows a 16-byte buffer.
- `fixed_stack` — uses our `FixedArray<char, 16>` to **reject** any write past the end of the buffer.

Each test program runs inside a **separate child process** (`fork()` + `execv()`), so if the vulnerable program crashes with a `SIGSEGV`, the main lab keeps running and records what happened.

---

## Features

- **5 data structures written from scratch** — no `std::stack`, `std::queue`, or `std::list`; we manage the nodes and pointers ourselves.
- **Buffer-overflow demonstration** — five inputs of increasing length show exactly when a 16-byte buffer overflows into the next variables.
- **Stack-protector comparison** — the same inputs are run against a program built *without* GCC's stack protector (`-fno-stack-protector`) and one built *with* it (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`).
- **Process isolation** — each test runs in its own child process, so a crash in the vulnerable program never takes down the lab.
- **ASCII visualizer** — prints the buffer/variable byte layout and the call graph right in the terminal.
- **Unit tests + GitHub Actions CI** — every data structure has tests that run automatically on each push.

---

## How It Fits Together

The main program `bin/dsa_lab` never runs an unchecked copy on its own stack. It queues each test input, sends it to a child process, and turns the child's output into data the visualizer can draw.

```mermaid
flowchart LR
    Q["ExecQueue of test inputs (FIFO)"] --> H["Harness (fork + pipe + execv)"]
    H -->|"Unchecked strcpy (-fno-stack-protector)"| V["bin/vuln_stack"]
    H -->|"FixedArray bounds check (-fstack-protector-strong)"| F["bin/fixed_stack"]
    V -->|"KEY=VALUE output + crash signal"| P["Output Parser"]
    F -->|"KEY=VALUE output + exit code"| P
    P --> SL["SnapshotList (history)"]
    SL --> VIZ["ASCII Visualizer"]
    CS["CallStack + CallTree (model the call path)"] --> VIZ
```

---

## The Five Data Structures

All five are implemented from scratch in C++17 — we allocate the nodes and update the pointers by hand.

| # | Structure | How it's built | Role in the lab | Key complexity | Source |
|---|---|---|---|---|---|
| 1 | `FixedArray<T, N>` | Plain `T data_[N]`; `write_checked()` tests `index < N` before writing | A buffer that refuses out-of-bounds writes | `O(1)` write · `O(N)` dump | [FixedArray.hpp](include/dsa/FixedArray.hpp) |
| 2 | `CallStack` | Singly-linked LIFO of `StackFrame` nodes | Models active call frames (function name + return address) | `O(1)` push/pop/peek | [CallStack.hpp](include/dsa/CallStack.hpp), [CallStack.cpp](src/dsa/CallStack.cpp) |
| 3 | `SnapshotList` | Doubly-linked list; deleted copy ops + destructor (RAII) | Step forward/back through results, scan for first corruption | `O(1)` append/step · `O(n)` scan | [SnapshotList.hpp](include/dsa/SnapshotList.hpp), [SnapshotList.cpp](src/dsa/SnapshotList.cpp) |
| 4 | `ExecQueue<T>` | Template FIFO with `front_`/`rear_` pointers | Dispatch test inputs in order | `O(1)` enqueue/dequeue | [ExecQueue.hpp](include/dsa/ExecQueue.hpp), [ExecQueue.cpp](src/dsa/ExecQueue.cpp) |
| 5 | `CallTree` | N-ary tree; recursive destructor; DFS lookup | Draw the function call graph | `O(V)` DFS find/render | [CallTree.hpp](include/dsa/CallTree.hpp), [CallTree.cpp](src/dsa/CallTree.cpp) |

> **Why from scratch?** The whole point of the DSA course is to manage the nodes, pointers, and memory ourselves. Each structure also keeps simple counters (e.g. `bounds_checks_`, `push_count_`, `traversal_ops_`) so you can see the operations happen live.

---

## Stack Memory Layout

In `targets/vuln_stack.cpp` the buffer and the variables after it sit next to each other in memory. `strcpy` writes toward **higher** addresses, so a too-long input spills past the 16-byte buffer into `auth_flag`, then `canary_guard`, and eventually the saved return address:

```
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | Offset            | Intact Frame (9B "HELLO_DSA")   | Overflowed Frame (24B 'A' x 24) | fixed_stack (24B input)         |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | +0x14 (4 bytes)   | canary_guard = 0xCAFEBABE       | 0x41414141  [CORRUPTED!]        | canary_guard = 0xCAFEBABE [OK]  |
  | +0x10 (4 bytes)   | auth_flag    = 0x00000000       | 0x41414141  [BYPASSED!]         | auth_flag    = 0x00000000 [OK]  |
  | +0x0c (4 bytes)   | buffer[12..15] = 00 00 00 00    | 41 41 41 41 ("AAAA")            | write_checked(16) -> FALSE      |
  | +0x08 (4 bytes)   | buffer[08..11] = 41 00 00 00    | 41 41 41 41 ("AAAA")            | BLOCKED_BY_BOUNDS_CHECK (rc=2)  |
  | +0x04 (4 bytes)   | buffer[04..07] = 4f 5f 44 53    | 41 41 41 41 ("AAAA")            | No out-of-bounds writes         |
  | +0x00 (4 bytes)   | buffer[00..03] = 48 45 4c 4c    | 41 41 41 41 ("AAAA")            | Buffer stays safely bounded     |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
   strcpy writes progress upward: +0x00 -> +0x10 (auth_flag) -> +0x14 (canary) -> ... -> saved return address
```

A 72-byte input writes far enough to destroy the saved return address, so `vuln_stack` crashes with `SIGSEGV (11)` — while `fixed_stack` simply rejects every write at or past index 16.

---

## Project Structure

```
stackflow-dsa-lab/
├── include/
│   ├── common.hpp              # Shared structs: FrameSnapshot, TestPayload, InstructionEvent
│   ├── dsa/
│   │   ├── FixedArray.hpp      # Template bounded array
│   │   ├── CallStack.hpp       # LIFO linked stack
│   │   ├── SnapshotList.hpp    # Doubly-linked history list
│   │   ├── ExecQueue.hpp       # Template FIFO queue
│   │   └── CallTree.hpp        # N-ary call-graph tree
│   └── core/
│       ├── Harness.hpp         # Runs a program in a child process
│       └── Visualizer.hpp      # ASCII rendering
├── src/
│   ├── dsa/                    # Implementations of all five structures
│   ├── core/
│   │   ├── Harness.cpp         # fork / pipe / execv / waitpid
│   │   └── Visualizer.cpp      # Terminal rendering
│   └── main.cpp                # Menu-driven lab
├── targets/
│   ├── vuln_stack.cpp          # Intentionally vulnerable (-fno-stack-protector)
│   └── fixed_stack.cpp         # Protected (-fstack-protector-strong, FORTIFY)
├── tests/
│   └── test_dsa.cpp            # Unit tests for all five data structures
├── .github/workflows/ci.yml
└── Makefile
```

---

## Quick Start

> **Requires Linux x86_64** (uses `fork`, `make`, `readelf`). On Windows, use **WSL** (`wsl --install`) or a Linux VM.

```bash
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
make all && make test
./bin/dsa_lab
```

For stable, repeatable memory addresses during a demo (disables ASLR for this run):

```bash
setarch $(uname -m) -R ./bin/dsa_lab
```

The menu:

```
[1] Run Full Demo (Buffer Overflow + telemetry for all 5 structures)
[2] Buffer Overflow & Stack-Protector Comparison (vuln_stack vs fixed_stack)
[3] Snapshot History Browser (Doubly-Linked List cursor)
[4] Pure Data-Structure Walkthrough (all 5 structures, no child processes)
[5] View Data-Structure Operations Telemetry Table
[0] Exit
```

Option **[4]** is the easiest place to start — it demonstrates all five structures on their own, with no child processes involved.

---

## Build & Verification Guide

### Build & Unit Tests

```bash
make all    # Builds dsa_lab, vuln_stack, fixed_stack, test_dsa
make test   # Runs the unit tests for all 5 data structures
```

### Verify Compiler Mitigations

```bash
make check-mitigations
```

Expected results:
- `bin/fixed_stack` — stack canary present (`__stack_chk_fail`, from `-fstack-protector-strong`) and built as a PIE (`-fPIE -pie`).
- `bin/vuln_stack` — **no** stack canary (`-fno-stack-protector`).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How a buffer overflow corrupts memory, and how the child-process isolation works |
| [docs/DSA_DESIGN.md](docs/DSA_DESIGN.md) | Why each data structure was chosen, viva-ready pseudocode, Big-O, test matrix |
| [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md) | 4-person demo script and viva question/answer prep |

---

## Educational Use Notice

The vulnerable program (`bin/vuln_stack`) is a small, self-contained teaching artifact for learning about memory safety in an isolated, offline setting. Do not reuse vulnerable patterns like unchecked `strcpy` in real software. Licensed under the [MIT License](LICENSE).
