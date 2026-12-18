# Architecture

The lab is layered so that the data structures, the attack scenarios, and the
driver are independent and testable in isolation.

```
          +---------------------------+
          |         main.cpp          |   interactive menu / driver
          +-------------+-------------+
                        |
         +--------------v--------------+
         |   Vulnerability interface   |   run_vulnerable / run_hardened
         |   (core/Vulnerability.hpp)  |   info / mitigation
         +------+---------------+------+
                |               |
    +-----------v--+        +---v-------------------+
    |  attacks/*   |        |   core primitives     |
    |  7 scenarios |  use   |  GuardedFrame<Cap>    |
    +-----------+--+------->|  InstrumentedAllocator|
                |          |  Telemetry            |
         +------v------+   +-----------+-----------+
         |   dsa/*     |               |
         | FixedArray  |<--------------+
         | CallStack   |
         | SnapshotList|
         | ExecQueue   |
         | AttackTree  |
         +-------------+
```

## Layers

- **Data structures (`dsa/`)** — five containers with no dependency on the attack
  layer. `FixedArray` and `AttackTree` are header-only; the rest separate
  declaration (`include/dsa`) from definition (`src/dsa`). They know nothing about
  security; they just enforce their own invariants.

- **Core primitives (`core/`)**
  - `Vulnerability` — the abstract interface every scenario implements.
  - `GuardedFrame<Cap>` — a self-contained model of a stack frame
    (`buffer | auth_flag | canary | saved_ret`) used to demonstrate spatial and
    control-flow corruption deterministically, without touching the real stack.
  - `InstrumentedAllocator` — a shadow heap that tracks each block's size and
    liveness, so temporal-safety bugs are detected deterministically.
  - `Telemetry` — a single process-wide counter block (Meyers singleton).

- **Attack scenarios (`attacks/`)** — one translation unit per weakness. Each is a
  `Vulnerability` subclass with a vulnerable path, a hardened path, static
  `VulnInfo` (id, CWE, category, severity, structure), and a one-line mitigation.
  `Registry.cpp` builds the ordered catalogue and defines the enum-to-string
  helpers.

- **Driver (`main.cpp`)** — a menu that lists the catalogue, runs one or all
  scenarios, walks the data structures, prints the attack-surface tree, and shows
  telemetry.

## Data flow of one scenario

```
make_attack_catalogue()  ->  vector<unique_ptr<Vulnerability>>
                             |
driver picks one  --------->  v.run_vulnerable()  -> AttackResult { breached, verdict, log, hexdump }
                             v.run_hardened()    -> AttackResult { breached=false, "BLOCKED", ... }
                             |
                             telemetry counters updated, result printed
```

## Adding a weakness

1. Declare a `Vulnerability` subclass in `include/attacks/Attacks.hpp`.
2. Implement `info()`, `run_vulnerable()`, `run_hardened()`, `mitigation()` in a
   new `src/attacks/<Name>.cpp`.
3. Add one `make_unique<...>()` line to `make_attack_catalogue()` in `Registry.cpp`.
4. Add the source to `ATTACK_SRCS` in the `Makefile` and, if it has genuine UB, a
   matching `poc/<name>.c`.

The unit tests iterate the whole catalogue, so a new scenario is covered
automatically by the "vulnerable breaches, hardened blocks" invariant.

## Safety model

The interactive lab is deterministic and never executes real undefined behaviour:
spatial corruption is confined to a `GuardedFrame` object's own bytes, and
temporal bugs are detected through the allocator's shadow records rather than by
dereferencing freed memory. The genuine UB lives only in `poc/`, which is compiled
under AddressSanitizer / UBSan and expected to abort.
