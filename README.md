# StackFlow DSA Lab

**A C++17 systems-programming laboratory** that bridges Data Structures & Algorithms with low-level Linux `x86_64` memory safety. Five custom-built DSA structures visualize stack corruption, control-flow hijacking, and GCC compiler defenses — live, in an isolated POSIX process sandbox.

[![CI](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat&logo=cplusplus)
![Platform](https://img.shields.io/badge/Platform-Linux%20x86__64-FCC624?style=flat&logo=linux&logoColor=black)
![ABI](https://img.shields.io/badge/ABI-System%20V%20AMD64-333333?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

**Author:** Muhammad Abdullah Maaz ([@krnlbash](https://github.com/krnlbash))

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [System Architecture](#system-architecture)
4. [Data Structures](#data-structures)
5. [Stack Memory Layout](#stack-memory-layout)
6. [Control-Flow Hijacking — `ret2win`](#control-flow-hijacking--ret2win)
7. [Project Structure](#project-structure)
8. [Quick Start](#quick-start)
9. [Build & Verification Guide](#build--verification-guide)
10. [Documentation](#documentation)
11. [Educational Use Notice](#educational-use-notice)

---

## Overview

StackFlow DSA Lab demonstrates how the five core data structures taught in a DSA course — arrays, stacks, linked lists, queues, and trees — map directly onto real low-level systems problems:

| DSA Concept | Implementation | Systems Role |
|---|---|---|
| Bounded array | `FixedArray<T, N>` | Stack buffer bounds enforcement |
| LIFO stack | `CallStack` | Activation record & overflow modelling |
| Doubly-linked list | `SnapshotList` | Bidirectional memory history |
| FIFO queue | `ExecQueue<T>` | Deterministic payload dispatch |
| N-ary tree | `CallTree` | Control-flow graph with hijacked edges |

Every module runs inside an **isolated child process** via `fork()` / `pipe()` / `execv()`. A `SIGSEGV` in the vulnerable binary never crashes the lab coordinator.

---

## Features

- **5 from-scratch DSA implementations** — no `std::stack`, `std::queue`, or `std::list` wrappers; raw pointer arithmetic throughout
- **3 security modules** — stack overflow, GCC mitigation comparison (`-fno-stack-protector` vs `-fstack-protector-strong`), and `ret2win` control-flow hijacking
- **Dynamic `RIP_OFFSET` probing** — `__builtin_frame_address(0)` measures the exact `saved RIP` slot at runtime before constructing the exploit payload
- **`__attribute__((force_align_arg_pointer))`** — guarantees SSE-safe `RSP` alignment in `privileged_target()` after `RET` hijack
- **`poll(2)`-based concurrent pipe drain** — prevents the 64 KB kernel buffer deadlock when both stdout and stderr produce output simultaneously
- **ASCII memory visualizer** — renders live stack frame byte-maps and call-graph trees in the terminal
- **GitHub Actions CI** — builds, unit-tests, and verifies ELF mitigations on every push

---

## System Architecture

`bin/dsa_lab` never executes vulnerable memory writes inside its own address space. Every payload is queued in `ExecQueue<TestPayload>` and dispatched into an isolated child ELF binary via `fork()`, `pipe()`, `dup2()`, `execv()`, and `waitpid()`, ensuring `SIGSEGV` faults are captured cleanly as telemetry.

```mermaid
flowchart LR
    Q["ExecQueue of TestPayload (FIFO)"] --> H["POSIX Harness (fork + pipe + execv)"]
    H -->|"Unchecked strcpy (-fno-stack-protector)"| V["bin/vuln_stack (ELF)"]
    H -->|"FixedArray + SSP + FORTIFY (-fPIE)"| F["bin/fixed_stack (ELF)"]
    H -->|"Probe and memcpy (-no-pie)"| R["bin/ret2win_lab (ELF)"]
    V -->|"stdout KEY=VALUE + waitpid SIGSEGV"| P["Telemetry Parser"]
    F -->|"stdout KEY=VALUE + exit 0 or 2"| P
    R -->|"stdout EVENT + _exit 0"| P
    P --> SL["SnapshotList (Doubly Linked List)"]
    P --> CS["CallStack (LIFO Frames)"]
    P --> CT["CallTree (N-ary DFS Graph)"]
    SL --> VIZ["ASCII Memory and Telemetry Visualizer"]
    CS --> VIZ
    CT --> VIZ
```

---

## Data Structures

All five structures are implemented from scratch in C++17 — no STL container adapters.

| # | Structure | Internals | Security Role | Key Complexities | Sources |
|---|---|---|---|---|---|
| 1 | `FixedArray<T, N>` | Contiguous `T data_[N]` in the stack frame; `write_checked()` enforces `index < N` | Bounds-checked buffer rejecting writes ≥ `N` | `O(1)` write/at · `O(N)` dump | [FixedArray.hpp](include/dsa/FixedArray.hpp) |
| 2 | `CallStack` | Singly-linked LIFO `CallStackNode`s; `apply_overflow_to_top()` simulates Little-Endian smash | Models `RBP`, `saved_rbp`, `saved_rip`, and linear smash | `O(1)` push/pop/peek | [CallStack.hpp](include/dsa/CallStack.hpp), [CallStack.cpp](src/dsa/CallStack.cpp) |
| 3 | `SnapshotList` | Doubly-linked `SnapshotNode`s; non-copyable RAII (deleted copy ops + explicit destructor) | Bidirectional frame history & first-corruption scan | `O(1)` append/step · `O(n)` scan | [SnapshotList.hpp](include/dsa/SnapshotList.hpp), [SnapshotList.cpp](src/dsa/SnapshotList.cpp) |
| 4 | `ExecQueue<T>` | Template FIFO with `front_`/`rear_` pointers; explicit instantiation for `TestPayload` and `InstructionEvent` | Payload dispatch and CPU instruction replay | `O(1)` enqueue/dequeue | [ExecQueue.hpp](include/dsa/ExecQueue.hpp), [ExecQueue.cpp](src/dsa/ExecQueue.cpp) |
| 5 | `CallTree` | N-ary `CallNode` tree; recursive post-order destructor; pre-order DFS lookup | Call-graph rendering with normal vs. hijacked `RET` edges | `O(V)` DFS find/render | [CallTree.hpp](include/dsa/CallTree.hpp), [CallTree.cpp](src/dsa/CallTree.cpp) |

---

## Stack Memory Layout

In `targets/vuln_stack.cpp` (`FrameContext`) and `targets/fixed_stack.cpp` (`SafeFrameContext`), buffer writes progress toward higher addresses while the stack grows downward — the classic linear overflow path:

```
  HIGH ADDRESS (+0x20 / RBP+0x08)
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | Stack Offset      | Intact Frame (9B "HELLO_DSA")   | Overflowed Frame (24B 'A' × 24) | FixedArray<char,16> (24B Input) |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | [RBP + 0x08]      | saved RIP → main() return       | (smashed on 72B payload → SEGV) | saved RIP → main() intact       |
  | [RBP + 0x00]      | saved RBP → caller frame        | (smashed on 72B payload → SEGV) | saved RBP → caller intact       |
  | +0x14 (4 bytes)   | canary_guard = 0xCAFEBABE       | 0x41414141  [CORRUPTED!]        | canary_guard = 0xCAFEBABE [OK]  |
  | +0x10 (4 bytes)   | auth_flag    = 0x00000000       | 0x41414141  [AUTH BYPASSED!]    | auth_flag    = 0x00000000 [OK]  |
  | +0x0c (4 bytes)   | buffer[12..15] = 00 00 00 00    | 41 41 41 41 ("AAAA")            | write_checked(16) → FALSE       |
  | +0x08 (4 bytes)   | buffer[08..11] = 41 00 00 00    | 41 41 41 41 ("AAAA")            | BLOCKED_BY_BOUNDS_CHECK (rc=2)  |
  | +0x04 (4 bytes)   | buffer[04..07] = 4f 5f 44 53    | 41 41 41 41 ("AAAA")            | Zero out-of-bounds writes       |
  | +0x00 (4 bytes)   | buffer[00..03] = 48 45 4c 4c    | 41 41 41 41 ("AAAA")            | Buffer remains safely bounded   |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  LOW ADDRESS  (+0x00 / buffer[0])   strcpy/memcpy writes progress upward: +0x00 → +0x10 → +0x14 → saved RBP → saved RIP
```

---

## Control-Flow Hijacking — `ret2win`

In `targets/ret2win_lab.cpp`, `--probe` uses `__builtin_frame_address(0)` to measure `RIP_OFFSET = (RBP + 8) − &packet_buf[0]`. The harness then packs `&privileged_target` in Little-Endian order so `process_packet`'s `RET` pops the forged return pointer:

```mermaid
graph TD
    START["_start (ELF Entry)"] --> MAIN["main()"]
    MAIN -->|"CALL process_packet"| PROC["process_packet (32-byte packet_buf)"]
    PROC -->|"Normal RET (intact saved RIP)"| RESUME["main() — resume normal execution"]
    PROC -.->|"Hijacked RET (saved RIP overwritten via memcpy)"| WIN["privileged_target() (force_align_arg_pointer)"]
    WIN -->|"fflush + _exit(0)"| DONE["EVENT=HIJACKED_TO_PRIVILEGED_TARGET"]
```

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
│       ├── Harness.hpp         # POSIX process isolation interface
│       └── Visualizer.hpp      # ASCII rendering interface
├── src/
│   ├── dsa/                    # Implementations for all five structures
│   └── core/
│       ├── Harness.cpp         # fork/pipe/execv/poll/waitpid
│       └── Visualizer.cpp      # Terminal rendering
├── targets/
│   ├── vuln_stack.cpp          # Intentionally vulnerable (-fno-stack-protector, -no-pie)
│   ├── fixed_stack.cpp         # Protected (-fstack-protector-strong, -fPIE, FORTIFY)
│   └── ret2win_lab.cpp         # Return-to-win exploit target
├── tests/
│   └── test_dsa.cpp            # Unit tests for all five DSA structures
├── .github/workflows/ci.yml    # GitHub Actions: build + test + mitigation checks
└── Makefile
```

---

## Quick Start

```bash
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
make all && make test
./bin/dsa_lab
```

For deterministic classroom stack addresses (disables ASLR):

```bash
setarch $(uname -m) -R ./bin/dsa_lab
```

---

## Build & Verification Guide

### Build & Unit Tests

```bash
make all    # Builds dsa_lab, vuln_stack, fixed_stack, ret2win_lab, test_dsa
make test   # Runs all 5 DSA unit test suites
```

### Verify ELF Compiler Mitigations

```bash
make check-mitigations
```

Expected results:
- `bin/fixed_stack` — `__stack_chk_fail` present (`-fstack-protector-strong`), `ET_DYN` PIE (`-fPIE -pie`), `-D_FORTIFY_SOURCE=2`
- `bin/vuln_stack` & `bin/ret2win_lab` — no stack canary (`-fno-stack-protector`), `ET_EXEC` non-PIE (`-no-pie`)

### Optional GDB Stack Inspection

```bash
gdb -q ./bin/ret2win_lab
(gdb) break process_packet
(gdb) run --probe
(gdb) info frame
(gdb) x/8gx $rsp
```

---

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System V AMD64 stack frame mechanics, `force_align_arg_pointer`, POSIX isolation internals |
| [docs/DSA_DESIGN.md](docs/DSA_DESIGN.md) | DSA justification, viva-ready pseudocode, Big-O derivations, edge-case test matrix |
| [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md) | Projector demo script and 10 technical instructor Q&As |

---

## Educational Use Notice

All intentionally vulnerable binaries (`bin/vuln_stack`, `bin/ret2win_lab`) are self-contained academic artifacts compiled for isolated offline learning and defensive security education. Do not deploy vulnerable patterns in production systems. Licensed under the [MIT License](LICENSE).
