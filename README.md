# stackflow-dsa-lab

**StackFlow DSA Lab** — An escalating Linux `x86_64` (System V AMD64 ABI) memory-safety and control-flow laboratory demonstrating how raw C++17 data structures visualize contiguous stack corruption, `ret2win` instruction-pointer redirection, and modern GCC compiler defenses.

[![CI](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/stackflow-dsa-lab/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20x86__64-557C94?style=flat)
![ABI](https://img.shields.io/badge/ABI-System%20V%20AMD64-333333?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

Author: **Muhammad Abdullah Maaz** ([@krnlbash](https://github.com/krnlbash))

---

## Visual 1 — System Architecture & POSIX Process Isolation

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

## Visual 2 — Stack Frame Memory Layout & Overflow Mechanics

In `targets/vuln_stack.cpp` (`FrameContext`) and `targets/fixed_stack.cpp` (`SafeFrameContext`), memory grows upward toward higher stack addresses during linear `strcpy` / `memcpy` writes while the stack itself grows downward:

```text
  HIGH ADDRESS (+0x20 / RBP+0x08)
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | Stack Offset      | Intact Frame (9B "HELLO_DSA")   | Overflowed Frame (24B 'A' * 24) | FixedArray<char,16> (24B Input) |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  | [RBP + 0x08]      | saved RIP -> main() return      | (smashed on 72B payload->SEGV)  | saved RIP -> main() intact      |
  | [RBP + 0x00]      | saved RBP -> caller frame       | (smashed on 72B payload->SEGV)  | saved RBP -> caller intact      |
  | +0x14 (4 bytes)   | canary_guard = 0xCAFEBABE       | 0x41414141  [CORRUPTED!]        | canary_guard = 0xCAFEBABE [OK]  |
  | +0x10 (4 bytes)   | auth_flag    = 0x00000000       | 0x41414141  [AUTH BYPASSED!]    | auth_flag    = 0x00000000 [OK]  |
  | +0x0c (4 bytes)   | buffer[12..15] = 00 00 00 00    | 41 41 41 41 ("AAAA")            | write_checked(16) -> FALSE      |
  | +0x08 (4 bytes)   | buffer[08..11] = 41 00 00 00    | 41 41 41 41 ("AAAA")            | BLOCKED_BY_BOUNDS_CHECK (rc=2)  |
  | +0x04 (4 bytes)   | buffer[04..07] = 4f 5f 44 53    | 41 41 41 41 ("AAAA")            | Zero out-of-bounds writes       |
  | +0x00 (4 bytes)   | buffer[00..03] = 48 45 4c 4c    | 41 41 41 41 ("AAAA")            | Buffer remains safely bounded   |
  +-------------------+---------------------------------+---------------------------------+---------------------------------+
  LOW ADDRESS  (+0x00 / buffer[0])   Linear strcpy writes progress upward: +0x00 -> +0x10 -> +0x14 -> saved RBP -> saved RIP
```

---

## Visual 3 — Control-Flow Redirection Graph (`ret2win`)

In `targets/ret2win_lab.cpp`, `--probe` measures `RIP_OFFSET = (RBP + 8) - &packet_buf[0]` using `__builtin_frame_address(0)`. The harness then packs `&privileged_target` in Little-Endian order so `process_packet`'s `RET` instruction pops the forged return pointer instead of returning to `main`:

```mermaid
graph TD
    START["_start (ELF Entry)"] --> MAIN["main()"]
    MAIN -->|"CALL process_packet"| PROC["process_packet (32-byte packet_buf)"]
    PROC -->|"Normal RET (intact saved RIP)"| RESUME["main() (resume normal execution)"]
    PROC -.->|"Hijacked RET (saved RIP overwritten via memcpy)"| WIN["privileged_target() (force_align_arg_pointer)"]
    WIN -->|"fflush + _exit(0)"| DONE["EVENT=HIJACKED_TO_PRIVILEGED_TARGET"]
```

---

## Data Structures & Big-O Complexity Matrix

All five data structures are implemented from scratch in C++17 (no `std::stack`, `std::queue`, or `std::list` wrappers).

| # | Data Structure | Implementation Details | Security Lab Role | Time Complexity | Space | Source Files |
|---|---|---|---|---|---|---|
| 1 | `FixedArray<T, N>` | Contiguous `T data_[N]`: `O(1)` bounds protection via `write_checked()` / `at_checked()`, while `write_unchecked()` / `raw_ptr()` simulate raw C-style indexing | Bounds-checked stack buffer rejecting `index >= N` | `O(1)` write/at, `O(N)` dump | `O(N)` | [FixedArray.hpp](include/dsa/FixedArray.hpp) |
| 2 | `CallStack` | Custom LIFO singly-linked `CallStackNode`s | Models `RBP`, `saved_rbp`, `saved_rip`, and linear smash | `O(1)` push/pop/peek | `O(d)` | [CallStack.hpp](include/dsa/CallStack.hpp), [CallStack.cpp](src/dsa/CallStack.cpp) |
| 3 | `SnapshotList` | Custom doubly-linked `SnapshotNode`s + non-copyable RAII ownership (`= delete` copy ops + explicit destructor) | Bidirectional frame history & first-corruption scan | `O(1)` append/step, `O(n)` scan | `O(n)` | [SnapshotList.hpp](include/dsa/SnapshotList.hpp), [SnapshotList.cpp](src/dsa/SnapshotList.cpp) |
| 4 | `ExecQueue<T>` | Custom template FIFO `QueueNode`s (`front_`/`rear_`) | Payload dispatch & CPU instruction replay queue | `O(1)` enqueue/dequeue | `O(n)` | [ExecQueue.hpp](include/dsa/ExecQueue.hpp), [ExecQueue.cpp](src/dsa/ExecQueue.cpp) |
| 5 | `CallTree` | Custom N-ary `CallNode` tree + recursive post-order cleanup | Pre-order DFS lookup & box-drawn call-graph rendering | `O(V)` DFS find/render | `O(V)` | [CallTree.hpp](include/dsa/CallTree.hpp), [CallTree.cpp](src/dsa/CallTree.cpp) |

---

## Kali Linux Build, Verification & Debugging Guide

### 1. Build & Run Unit Tests
```bash
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
make all && make test
```

### 2. Verify ELF Compiler Mitigations (`readelf`)
```bash
make check-mitigations
```
Expected verification checks:
- `bin/fixed_stack`: `__stack_chk_fail` present (`-fstack-protector-strong`), `ET_DYN` PIE enabled (`-fPIE -pie`), `-D_FORTIFY_SOURCE=2`.
- `bin/vuln_stack` & `bin/ret2win_lab`: no stack canary (`-fno-stack-protector`), `ET_EXEC` non-PIE (`-no-pie`).

### 3. Run Interactive Lab (With & Without ASLR)
```bash
# Recommended for deterministic classroom stack addresses:
setarch $(uname -m) -R ./bin/dsa_lab

# Standard execution:
./bin/dsa_lab
```

### 4. Optional `gdb` Stack Frame Inspection
```bash
gdb -q ./bin/ret2win_lab
(gdb) break process_packet
(gdb) run --probe
(gdb) info frame
(gdb) x/8gx $rsp
```

---

## Documentation
- [docs/DSA_DESIGN.md](docs/DSA_DESIGN.md) — Instructor-facing DSA rationale, viva-ready pseudocode, Big-O derivations, and edge-case test matrix.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System V AMD64 stack frames, `__attribute__((force_align_arg_pointer))`, and POSIX isolation internals.
- [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md) — 4-person projector demo script (starting with `make test` and Option 6) and 10 technical instructor viva Q&As.

---

## Educational & Authorized Use Notice

All intentionally vulnerable binaries (`bin/vuln_stack`, `bin/ret2win_lab`) are self-contained academic artifacts compiled specifically for isolated offline learning and defensive security education. Do not deploy vulnerable patterns in production systems. Licensed under the [MIT License](LICENSE).
