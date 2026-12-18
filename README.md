# StackFlow Security Lab

**A from-scratch C++17 memory-safety lab.** Seven classic vulnerability classes, each shown as a *vulnerable* implementation next to a *hardened* one, all built on five hand-written data structures. Every unsafe pattern is also reproduced as a tiny proof-of-concept that **AddressSanitizer / UBSan catch in CI**, so the exploits are real, not hand-waved.

[![CI](https://github.com/krnlbash/stackflow-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/stackflow-security-lab/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat&logo=cplusplus)
![Sanitizers](https://img.shields.io/badge/ASan%20%2B%20UBSan-CI%20verified-brightgreen?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

**Author:** Muhammad Abdullah Maaz ([@krnlbash](https://github.com/krnlbash))

---

## Overview

StackFlow began as a data-structures assignment and grew into a small security
research lab. It answers one question in a way you can run and read:

> *How do the classic memory-safety bugs actually corrupt a program, and what
> single change in each case stops them?*

Instead of describing exploits in the abstract, every weakness is a pair of code
paths you can execute:

- a **vulnerable** path that performs the real unsafe operation (unchecked copy,
  dangling read, wrapped size calculation, attacker-controlled format string, …)
  and reports exactly what the attacker achieved, and
- a **hardened** path that takes the same payload and defeats it with one
  concrete control (a bounds check, a liveness guard, a checked multiply, a
  constant format string, a stack canary).

The whole lab is **deterministic and safe to run** — it never corrupts the real
process — while a separate [`poc/`](poc/) set contains the genuine undefined
behaviour, compiled under sanitizers so CI proves each bug is real.

## Why it is more than a class project

- **Seven CWE-mapped vulnerability classes**, spanning spatial, temporal,
  arithmetic, injection and control-flow safety.
- **Vulnerable-vs-hardened** design: the fix is never implied, it is executed.
- **Real sanitizer proofs in CI** (ASan + UBSan on GCC and Clang), not screenshots.
- **Five data structures implemented from scratch** — no STL containers behind
  the demos — each annotated with its invariants and Big-O.
- A clean, extensible architecture: adding a weakness is one `Vulnerability`
  subclass and one line in the registry.

## The attack catalogue

| ID | Weakness | CWE | Category | Built on | The one fix |
|----|----------|-----|----------|----------|-------------|
| A1 | Stack buffer overflow | CWE-121 | Spatial | `FixedArray` / `GuardedFrame` | `write_checked` rejects index ≥ capacity |
| A2 | Off-by-one write | CWE-193 | Spatial | `GuardedFrame` | strict `i < cap`, reserve the terminator slot |
| A3 | Use-after-free | CWE-416 | Temporal | `InstrumentedAllocator` | liveness check / owning `unique_ptr` |
| A4 | Double free | CWE-415 | Temporal | `InstrumentedAllocator` | track liveness, null after free (RAII) |
| A5 | Integer overflow → undersized alloc | CWE-190 | Arithmetic | `ExecQueue` sizing | checked multiply before allocating |
| A6 | Format string | CWE-134 | Injection | log handling | `printf("%s", input)`, never `printf(input)` |
| A7 | Saved return-address overwrite | CWE-787 | Control flow | `CallStack` / `GuardedFrame` | stack canary + NX + ASLR/PIE |

Full write-ups: [`docs/ATTACK_CATALOG.md`](docs/ATTACK_CATALOG.md) ·
threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## The five data structures

| Structure | Kind | Key operations | Role |
|-----------|------|----------------|------|
| `FixedArray<T,N>` | contiguous array | `write_checked` O(1), indexed access O(1) | the bounds-checked buffer |
| `CallStack` | linked LIFO stack | `push`/`pop` O(1) | models call frames for the return-address demo |
| `SnapshotList` | doubly-linked list | step O(1), `find_first_corruption` O(n) | browsable history of results |
| `ExecQueue<T>` | linked FIFO queue | `enqueue`/`dequeue` O(1) | ordered test / event feed |
| `AttackTree` | N-ary tree | DFS node/leaf/height O(n) | models the attack surface |

Design notes and complexity: [`docs/DSA_DESIGN.md`](docs/DSA_DESIGN.md).

## Build and run

### Linux / macOS / Kali (recommended)

```bash
make            # build the lab and the test suite
make test       # run the unit tests
make run        # launch the interactive lab
make asan       # build the sanitizer proof-of-concepts
```

### Windows (MinGW-w64)

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Iinclude src/main.cpp src/dsa/*.cpp src/attacks/*.cpp -o stackflow_lab.exe
```

The lab itself is portable C++17 and builds anywhere. The `poc/` sanitizer
proofs target a Linux toolchain (GCC/Clang with `-fsanitize=address,undefined`).

### The menu

```
[1] Attack catalogue (CWE, severity, data structure)
[2] Run all scenarios (vulnerable vs hardened)
[3] Run a single scenario
[4] Data-structure walkthrough (5 structures)
[5] Attack surface tree (N-ary tree)
[6] Telemetry table
[7] Learn mode (guided lessons)
[8] Spot the bug (quiz)
[9] Memory sandbox (try your own overflow)
[0] Exit
```

**New to this?** Start with **[7] Learn mode** — short, paced lessons that explain
each bug in plain English with an everyday analogy, a famous real-world incident,
a memory diagram, the live attack, and the one fix. Then experiment in
**[9] Memory sandbox** (type a write length and watch exactly which fields get
corrupted), and test yourself with **[8] Spot the bug**, a "vulnerable or safe?"
quiz that scores you and explains every answer. A full worksheet with an answer
key is in [`docs/LAB_GUIDE.md`](docs/LAB_GUIDE.md).

## Architecture

```
include/
  common.hpp              shared records
  core/
    Vulnerability.hpp     Vulnerability interface, VulnInfo, AttackResult
    Allocator.hpp         InstrumentedAllocator (temporal-safety shadow)
    Memory.hpp            GuardedFrame<Cap>, hex helpers
    Telemetry.hpp         process-wide counters
  dsa/                    FixedArray, CallStack, SnapshotList, ExecQueue, AttackTree
  attacks/Attacks.hpp     the seven scenario classes
src/
  main.cpp                interactive driver
  dsa/                    data-structure implementations
  attacks/                one translation unit per weakness + Registry
poc/                      genuine UB, compiled under sanitizers in CI
tests/                    unit tests (data structures + every scenario)
```

Each scenario implements `Vulnerability` (`run_vulnerable()`, `run_hardened()`,
`info()`, `mitigation()`) and is registered in `make_attack_catalogue()`. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Continuous integration

- **build + test** on both `g++` and `clang++`, plus a non-interactive run of
  every scenario.
- **sanitizers**: each `poc/` exploit is compiled with
  `-fsanitize=address,undefined` and must trip the sanitizer at runtime — a
  clean exit fails the build. This is the proof that the vulnerable patterns are
  genuinely exploitable, not simulated.

## Safety and scope

Everything here is for **education and defensive research**. The interactive lab
never corrupts real process memory; the `poc/` files are intentionally buggy and
are meant only to be run, offline, under a sanitizer to observe the diagnostic.
Do not deploy intentionally vulnerable code, or apply these techniques to systems
without explicit authorization.

## License

MIT — see [`LICENSE`](LICENSE).
