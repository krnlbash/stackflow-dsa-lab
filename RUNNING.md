# Running the Lab — Quick Reference Card

A one-page cheat sheet for the demo. For the full presentation plan, see [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md).

> **Needs Linux x86_64** (uses `fork`, `make`, `readelf`). On Windows, use WSL or a Linux VM.

---

## 1. One-time setup

```bash
# Tools (Kali/Debian usually already has these)
sudo apt update && sudo apt install -y g++ make binutils

# Get the code
git clone https://github.com/krnlbash/stackflow-dsa-lab.git
cd stackflow-dsa-lab
```

## 2. Build & test

```bash
make all               # build everything into bin/
make test              # run the 5 data-structure unit tests  -> expect 5x [PASS]
make check-mitigations # verify fixed_stack has a canary + PIE, vuln_stack does not
```

## 3. Run the lab (stable addresses for the projector)

```bash
setarch $(uname -m) -R ./bin/dsa_lab
```
`setarch -R` turns off ASLR **for this one process only** — nothing on the system is changed. (If `setarch` is missing, just run `./bin/dsa_lab`; addresses will differ each run.)

---

## Menu map

| Key | What it does | Use it to show |
|-----|--------------|----------------|
| `4` | Pure data-structure walkthrough (no child processes) | All five structures on their own — **best place to start** |
| `2` | Buffer overflow vs stack-protector comparison | The overflow progression, `vuln_stack` vs `fixed_stack` |
| `3` | Snapshot history browser | Doubly-linked list cursor (`n`/`p`/`f`/`r`/`q`) |
| `5` | Telemetry table | Live op counts + Big-O for all five structures |
| `1` | Full demo (overflow + telemetry) | One-shot run of the whole thing |
| `0` | Exit | |

**Snapshot browser keys:** `n` next · `p` prev · `f` first corruption · `r` reset · `q` back.

---

## What option `2` should show (sanity check)

| Input | `vuln_stack` | `fixed_stack` |
|-------|--------------|---------------|
| 9B / 15B | `INTACT` (fits in the 16-byte buffer) | `INTACT` |
| **20B** | `auth_flag` -> `0x41414141` (`OVERFLOW_CORRUPTED`) | `BLOCKED_BY_BOUNDS_CHECK`, exit 2 |
| **24B** | `canary_guard` also -> `0x41414141` | `BLOCKED_BY_BOUNDS_CHECK`, exit 2 |
| **72B** | crashes: `SIGSEGV (11)`, exit 139 | `BLOCKED_BY_BOUNDS_CHECK`, exit 2 |

The 72B crash is **expected** — the lab runs each target in a child process (`fork`), catches the signal, and keeps going.

---

## Suggested 4-person split (≈12–14 min)

1. **Person 1** — framing + `make test` + option `4`: the **linear** structures (`FixedArray`, `CallStack`, `ExecQueue`).
2. **Person 2** — option `4` continued: the **pointer** structures (`SnapshotList`, `CallTree`) + option `3` (history browser).
3. **Person 3** — option `2`: walk the overflow escalation, `vuln` vs `fixed`.
4. **Person 4** — `make check-mitigations` (canary/PIE) + option `5` (telemetry) + the `fork` / ASLR / `input_len` wrap-up.

Everyone should be able to explain all five structures and their Big-O — that is the core of a DSA viva.

---

## If something goes wrong

- `make: command not found` -> `sudo apt install -y make`
- `readelf: not found` -> `sudo apt install -y binutils`
- No `bin/` after `make all` -> run from the repo root (`cd stackflow-dsa-lab`).
- Addresses change every run -> use `setarch $(uname -m) -R ./bin/dsa_lab`.
