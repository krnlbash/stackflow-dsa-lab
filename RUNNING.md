# Running the Lab — Quick Reference Card

A one-page cheat sheet for the demo. For the full presentation plan, see [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md).

> Plain C++17 — builds with `g++` on Linux, or MinGW `g++` on Windows. No special tools needed.

---

## 1. One-time setup

```bash
# Tools (most Linux systems already have these)
sudo apt update && sudo apt install -y g++ make

# Get the code
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
```

## 2. Build, test, run

```bash
make all     # build into bin/
make test    # run the 4 data-structure unit tests  -> expect 4x [PASS]
make run     # launch the interactive lab  (or: ./bin/dsa_lab)
```

Everything runs in one process, so nothing can crash the lab.

---

## Menu map

| Key | What it does | Use it to show |
|-----|--------------|----------------|
| `4` | Pure data-structure walkthrough | All four structures on their own — **best place to start** |
| `2` | Buffer overflow demo | The overflow progression, unchecked vs bounds-checked |
| `3` | Snapshot history browser | Doubly-linked list cursor (`n`/`p`/`f`/`r`/`q`) |
| `5` | Telemetry table | Live op counts + Big-O for all four structures |
| `1` | Full demo (overflow + telemetry) | One-shot run of the whole thing |
| `0` | Exit | |

**Snapshot browser keys:** `n` next · `p` prev · `f` first corruption · `r` reset · `q` back.

---

## What option `2` should show (sanity check)

| Input | unchecked copy (`vuln_stack`) | bounds-checked (`fixed_stack`) |
|-------|-------------------------------|--------------------------------|
| 9B / 15B | `INTACT` (fits in the 16-byte buffer) | `INTACT` |
| **20B** | `auth_flag` overwritten (`AUTH_BYPASSED`) | `BLOCKED_BY_BOUNDS_CHECK` |
| **24B** | `canary_guard` also overwritten (`OVERFLOW_CORRUPTED`) | `BLOCKED_BY_BOUNDS_CHECK` |

The bounds check blocks every oversized write at or past index 16.

---

## Suggested 4-person split (≈12–14 min)

1. **Person 1 (Abdullah)** — framing + `make test` + option `4` (`FixedArray`), then option `2`: the **buffer-overflow demo** (`FixedArray` is the fix).
2. **Person 2 (Sanan)** — option `4` (`CallStack`: LIFO, `O(1)` push/pop) + a word on the build/tests.
3. **Person 3 (Salman)** — option `4` (`SnapshotList`: doubly-linked) + option `3` (history browser).
4. **Person 4 (Faizan)** — option `4` (`ExecQueue`: FIFO) + option `5` (telemetry) + wrap-up.

Everyone should be able to explain all four structures and their Big-O — that is the core of a DSA viva.

---

## If something goes wrong

- `make: command not found` -> `sudo apt install -y make` (or compile directly with `g++`, see the README).
- No `bin/` after `make all` -> run from the repo root (`cd stackflow-dsa-lab`).
- Windows: use the direct `g++` commands in the README's Quick Start.
