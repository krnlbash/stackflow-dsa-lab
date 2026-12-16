# StackFlow DSA Lab

**A C++17 learning project** that connects a Data Structures & Algorithms course to a hands-on look at how a **buffer overflow** corrupts memory. Four data structures, all built from scratch, drive and visualize a small, safe buffer-overflow demonstration that runs entirely in one process and never crashes.

[![CI](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat&logo=cplusplus)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

**Author:** Muhammad Abdullah Maaz ([@krnlbash](https://github.com/krnlbash)) — DSA semester project.

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [How It Fits Together](#how-it-fits-together)
4. [The Four Data Structures](#the-four-data-structures)
5. [Stack Memory Layout](#stack-memory-layout)
6. [Project Structure](#project-structure)
7. [Quick Start](#quick-start)
8. [Documentation](#documentation)
9. [Educational Use Notice](#educational-use-notice)

---

## Overview

Four of the data structures taught in a DSA course — arrays, stacks, linked lists, and queues — each play a role in a small memory-safety lab:

| DSA Concept | Our Implementation | Role in the Lab |
|---|---|---|
| Bounded array | `FixedArray<T, N>` | A buffer that checks every index before writing |
| LIFO stack | `CallStack` | Models the chain of active function call frames |
| Doubly-linked list | `SnapshotList` | Lets you step forward/back through recorded results |
| FIFO queue | `ExecQueue<T>` | Hands out test inputs in order |

The lab runs each test input through **two small routines**, both in the same process:
- `run_vuln_frame` — copies the input with **no size check**, so a long input overflows a 16-byte buffer into the fields right after it.
- `run_fixed_frame` — uses our `FixedArray<char, 16>` to **reject** any write past the end of the buffer.

Because the demo inputs are kept well within the surrounding storage, the overflow is real and clearly visible, but it can never crash the lab.

---

## Features

- **4 data structures written from scratch** — no `std::stack`, `std::queue`, or `std::list`; we manage the nodes and pointers ourselves.
- **Buffer-overflow demonstration** — four inputs of increasing length show exactly when a 16-byte buffer overflows into the next variables (`auth_flag`, then `canary_guard`).
- **Unchecked vs bounds-checked** — the same inputs run through an unchecked copy and through the `FixedArray` bounds check, side by side.
- **ASCII visualizer** — prints the buffer/variable byte layout and a simple call-frame view right in the terminal.
- **Unit tests + GitHub Actions CI** — every data structure has tests that run automatically on each push.
- **Portable** — plain C++17; builds with `g++` on Linux, or with MinGW `g++` on Windows.

---

## How It Fits Together

The lab queues each test input, runs it through the unchecked and the bounds-checked routine in-process, and turns the result into data the visualizer can draw.

```mermaid
flowchart LR
    Q["ExecQueue of test inputs (FIFO)"] --> D["run_vuln_frame / run_fixed_frame (in-process)"]
    D -->|"Unchecked copy"| R1["Overflow result"]
    D -->|"FixedArray bounds check"| R2["Blocked result"]
    R1 --> SL["SnapshotList (history)"]
    R2 --> SL
    SL --> VIZ["ASCII Visualizer"]
    CS["CallStack (models the call path)"] --> VIZ
```

---

## The Four Data Structures

All four are implemented from scratch in C++17 — we allocate the nodes and update the pointers by hand.

| # | Structure | How it's built | Role in the lab | Key complexity | Source |
|---|---|---|---|---|---|
| 1 | `FixedArray<T, N>` | Plain `T data_[N]`; `write_checked()` tests `index < N` before writing | A buffer that refuses out-of-bounds writes | `O(1)` write · `O(N)` dump | [FixedArray.hpp](include/dsa/FixedArray.hpp) |
| 2 | `CallStack` | Singly-linked LIFO of `StackFrame` nodes | Models active call frames (function name + return slot) | `O(1)` push/pop/peek | [CallStack.hpp](include/dsa/CallStack.hpp), [CallStack.cpp](src/dsa/CallStack.cpp) |
| 3 | `SnapshotList` | Doubly-linked list; deleted copy ops + destructor (RAII) | Step forward/back through results, scan for first corruption | `O(1)` append/step · `O(n)` scan | [SnapshotList.hpp](include/dsa/SnapshotList.hpp), [SnapshotList.cpp](src/dsa/SnapshotList.cpp) |
| 4 | `ExecQueue<T>` | Template FIFO with `front_`/`rear_` pointers | Dispatch test inputs in order | `O(1)` enqueue/dequeue | [ExecQueue.hpp](include/dsa/ExecQueue.hpp), [ExecQueue.cpp](src/dsa/ExecQueue.cpp) |

> **Why from scratch?** The whole point of the DSA course is to manage the nodes, pointers, and memory ourselves. Each structure also keeps simple counters (e.g. `bounds_checks_`, `push_count_`, `traversal_ops_`) so you can see the operations happen live.

---

## Stack Memory Layout

In `targets/vuln_stack.cpp` the buffer and the two values after it sit next to each other in memory. A copy with no size check writes toward **higher** addresses, so a too-long input spills past the 16-byte buffer into `auth_flag`, then `canary_guard`:

```
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | Offset            | Intact Frame (9B "HELLO_DSA")   | Overflowed Frame (24B 'A' x 24) | fixed_stack (24B input)         |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | +0x14 (4 bytes)   | canary_guard = 0xCAFEBABE       | 0x41414141  [OVERWRITTEN]       | canary_guard = 0xCAFEBABE [OK]  |
  | +0x10 (4 bytes)   | auth_flag    = 0x00000000       | 0x41414141  [OVERWRITTEN]       | auth_flag    = 0x00000000 [OK]  |
  | +0x0c (4 bytes)   | buffer[12..15] = 00 00 00 00    | 41 41 41 41 ("AAAA")            | write_checked(16) -> FALSE      |
  | +0x08 (4 bytes)   | buffer[08..11] = 41 00 00 00    | 41 41 41 41 ("AAAA")            | BLOCKED_BY_BOUNDS_CHECK          |
  | +0x04 (4 bytes)   | buffer[04..07] = 4f 5f 44 53    | 41 41 41 41 ("AAAA")            | No out-of-bounds writes         |
  | +0x00 (4 bytes)   | buffer[00..03] = 48 45 4c 4c    | 41 41 41 41 ("AAAA")            | Buffer stays safely bounded     |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
   The copy writes upward: +0x00 -> +0x10 (auth_flag) -> +0x14 (canary_guard).
```

A much larger input would keep writing past this region and could crash the program — which is exactly the kind of damage the `O(1)` bounds check in `fixed_stack` prevents.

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
│   │   └── ExecQueue.hpp       # Template FIFO queue
│   └── core/
│       ├── OverflowDemo.hpp    # In-process overflow demo (declarations)
│       └── Visualizer.hpp      # ASCII rendering
├── src/
│   ├── dsa/                    # Implementations of the four structures
│   ├── core/
│   │   └── Visualizer.cpp      # Terminal rendering
│   └── main.cpp                # Menu-driven lab
├── targets/
│   ├── vuln_stack.cpp          # Unchecked copy (overflows the buffer)
│   └── fixed_stack.cpp         # Bounds-checked copy (blocks the overflow)
├── tests/
│   └── test_dsa.cpp            # Unit tests for all four data structures
├── .github/workflows/ci.yml
└── Makefile
```

---

## Quick Start

Builds with any standard C++17 compiler. On Linux:

```bash
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
make all && make test
make run          # or: ./bin/dsa_lab
```

On Windows (MinGW `g++`), compile directly:

```bash
g++ -std=c++17 -O2 -Iinclude src/main.cpp src/dsa/*.cpp src/core/Visualizer.cpp targets/*.cpp -o dsa_lab
g++ -std=c++17 -O2 -Iinclude tests/test_dsa.cpp src/dsa/*.cpp -o test_dsa
```

The menu:

```
[1] Run Full Demo (Buffer Overflow + telemetry for all 4 structures)
[2] Buffer Overflow Demo (unchecked copy vs bounds-checked copy)
[3] Snapshot History Browser (Doubly-Linked List cursor)
[4] Pure Data-Structure Walkthrough (all 4 structures)
[5] View Data-Structure Operations Telemetry Table
[0] Exit
```

Option **[4]** is the easiest place to start — it demonstrates all four structures on their own.

---

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How a buffer overflow corrupts memory, and how the in-process demo works |
| [docs/DSA_DESIGN.md](docs/DSA_DESIGN.md) | Why each data structure was chosen, viva-ready pseudocode, Big-O, test matrix |
| [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md) | 4-person demo script and viva question/answer prep |

---

## Educational Use Notice

The vulnerable routine (`run_vuln_frame`) is a small, self-contained teaching artifact for learning about memory safety in an offline setting. Do not reuse unchecked-copy patterns in real software. Licensed under the [MIT License](LICENSE).
