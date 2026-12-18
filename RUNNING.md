# Running the Lab — Quick Reference

Plain C++17. Builds with `g++` or `clang++` on Linux, or MinGW `g++` on Windows.

## Build and run

```bash
make            # build bin/stackflow_lab and bin/test_suite
make test       # run the unit tests (expect ALL TESTS PASSED)
make run        # launch the interactive lab
make asan       # build the sanitizer proof-of-concepts (Linux)
```

Windows (MinGW-w64), no make required:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Iinclude src/main.cpp src/dsa/*.cpp src/attacks/*.cpp -o stackflow_lab.exe
```

## Menu

```
[1] Attack catalogue       list the 7 weaknesses with CWE, severity, structure
[2] Run all scenarios      every attack, vulnerable vs hardened, + summary
[3] Run a single scenario  pick one by number (1-7)
[4] Data-structure walk    the 5 structures and their operations
[5] Attack surface tree    the N-ary tree of the attack surface
[6] Telemetry table        counters gathered so far
[7] Learn mode             guided, paced lessons (start here if new)
[8] Spot the bug           "vulnerable or safe?" quiz with a score
[9] Memory sandbox         type a write length, watch what gets corrupted
[0] Exit
```

## Non-interactive (what CI runs)

```bash
printf "2\n0\n" | ./bin/stackflow_lab   # run every scenario, then exit
```

## Sanitizer proofs

```bash
make asan CC=clang
ASAN_OPTIONS=exitcode=99 ./bin/poc_use_after_free   # aborts: the bug is real
```

Each `poc/*.c` is intentionally buggy and is expected to trip AddressSanitizer or
UBSan. A clean exit would mean the sanitizer did not fire.
