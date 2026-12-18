# Threat Model

A compact threat model for the lab, framed the way a security review would.

## Assets

- **Control flow** — the saved return address / instruction pointer.
- **Program state** — an authentication flag, session records, length fields.
- **Heap integrity** — allocator metadata (free lists).
- **Confidentiality** — stack and heap contents that should not leak.

## Attacker model

A remote or local attacker who controls **input length and content** (the bytes
copied into a buffer, the size requested, the "log message"), but not the source
code. This is the standard model for memory-safety bugs in C/C++ services.

## Attack surface (N-ary tree)

```
Process attack surface
|-- Stack memory
|   |-- Stack buffer overflow            [CWE-121]
|   |-- Off-by-one write                 [CWE-193]
|   `-- Saved return-address overwrite   [CWE-787]
|-- Heap memory
|   |-- Use-after-free                   [CWE-416]
|   |-- Double free                      [CWE-415]
|   `-- Integer overflow -> undersized   [CWE-190]
`-- Untrusted interface
    `-- Format string                    [CWE-134]
```

This is exactly the `AttackTree` data structure the lab builds and prints
(option 5), so the model and the code are the same artifact.

## Trust boundaries

Untrusted data crosses into the program at three points:

1. **Copy into a fixed buffer** — guarded by `FixedArray::write_checked`.
2. **Size used for allocation** — guarded by a checked multiply.
3. **Text used for formatting/logging** — guarded by a constant format string.

Every scenario is an instance of data crossing one of these boundaries without a
check (vulnerable) versus with it (hardened).

## Controls and where they apply

| Control | Stops | In the lab |
|---------|-------|------------|
| Bounds checking | A1, A2 | `FixedArray::write_checked`, strict loop bounds |
| Ownership / liveness (RAII, `unique_ptr`) | A3, A4 | `InstrumentedAllocator`, null-after-free |
| Checked arithmetic | A5 | overflow guard before `malloc` |
| Constant format strings | A6 | `printf("%s", input)` |
| Stack canary | A7 | guard word checked before return |
| NX / DEP | A7 | injected payload non-executable |
| ASLR / PIE | A7 | randomised addresses defeat fixed targets |

## Residual risk

The hardened paths stop the specific classes modelled here. A complete defence in
a real system also needs: compiler hardening on by default
(`-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE`), sanitizers in CI (this
repo), fuzzing of the parsers, and memory-safe languages or containers where the
invariants can be enforced by the type system rather than by discipline.
