# Attack Catalogue

Each scenario ships a vulnerable and a hardened implementation that take the same
payload. The lab runs both and prints the verdict; the `poc/` folder reproduces
the genuine undefined behaviour for AddressSanitizer / UBSan.

Severity uses a simple Low / Medium / High / Critical scale based on the typical
real-world impact of the class.

---

## A1 - Stack Buffer Overflow (CWE-121, Critical)

- **Category:** spatial memory safety · **Structure:** `FixedArray<char,16>` / `GuardedFrame<16>`
- **Bug:** an unchecked copy writes a 24-byte payload into a 16-byte buffer. The
  extra bytes land in the adjacent `auth_flag`, overwriting it with `0x41414141`.
- **Impact:** adjacent program state (an authentication flag) is corrupted — an
  authentication bypass.
- **Fix:** `FixedArray::write_checked(i, v)` evaluates `if (i >= N) return false;`
  in O(1) before every write, so nothing lands outside the buffer.
- **PoC:** `poc/stack_buffer_overflow.c` → ASan `stack-buffer-overflow`.

## A2 - Off-by-One Write (CWE-193, High)

- **Category:** spatial memory safety · **Structure:** `GuardedFrame<16>`
- **Bug:** a loop bound of `i <= len` (instead of `i < len`), or writing a NUL
  terminator at `buffer[len]` when `len == capacity`, writes exactly one byte past
  the buffer.
- **Impact:** a single-byte overwrite is enough to corrupt a length field or the
  low byte of a pointer — the basis of many real exploits.
- **Fix:** iterate with a strict `i < capacity` bound and reserve one slot for the
  terminator (`len < capacity`).
- **PoC:** `poc/off_by_one.c` → ASan `heap-buffer-overflow` of size 1.

## A3 - Use-After-Free (CWE-416, Critical)

- **Category:** temporal memory safety · **Structure:** `InstrumentedAllocator`
- **Bug:** an object is freed, then read through a lingering ("dangling") pointer.
  The allocator may have handed the same slot to an attacker, who plants
  `is_admin = 1`; the stale read now returns attacker data.
- **Impact:** information disclosure or privilege escalation.
- **Fix:** route access through ownership that knows the object's lifetime. The
  `InstrumentedAllocator` marks the block dead on free and refuses stale reads;
  in production an owning `std::unique_ptr` makes the pointer unable to dangle.
- **PoC:** `poc/use_after_free.c` → ASan `heap-use-after-free`.

## A4 - Double Free (CWE-415, High)

- **Category:** temporal memory safety · **Structure:** `InstrumentedAllocator`
- **Bug:** the same pointer is freed twice. On a real heap this corrupts the
  allocator's free list (tcache/fastbin), a well-known exploitation primitive.
- **Impact:** heap metadata corruption leading to arbitrary allocation / write.
- **Fix:** track block liveness and null the pointer after freeing, so the second
  free is a no-op; RAII frees exactly once.
- **PoC:** `poc/double_free.c` → ASan `attempting double-free`.

## A5 - Integer Overflow to Undersized Allocation (CWE-190 → CWE-131, High)

- **Category:** arithmetic safety · **Structure:** `ExecQueue` capacity arithmetic
- **Bug:** `total = count * size` is computed in 32 bits. With `count = 0x20000001`
  and `size = 16` the true product (≈ 8.6 GB) wraps to **16**. A 16-byte buffer is
  allocated, then the code writes the intended huge length into it.
- **Impact:** a massive heap overflow from a size that *looks* validated.
- **Fix:** a checked multiply — `if (size != 0 && count > MAX / size) reject;` —
  or `size_t` arithmetic with an explicit overflow guard, before allocating.
- **PoC:** `poc/integer_overflow.c` → ASan `heap-buffer-overflow`.

## A6 - Format String (CWE-134, High)

- **Category:** injection · **Structure:** log-string handling
- **Bug:** untrusted input is passed as the *format* argument: `printf(input)`.
  Specifiers in the input (`%x`, `%n`) are interpreted, reading stack words and,
  with `%n`, writing to an address taken from the stack.
- **Impact:** memory disclosure and an arbitrary write — often full compromise.
- **Fix:** never let data become the format. Use a constant format and pass the
  input as an argument: `printf("%s", input)`.
- **Note:** the lab detects and reports the specifiers without executing them.

## A7 - Saved Return-Address Overwrite (CWE-787, Critical)

- **Category:** control-flow integrity · **Structure:** `CallStack` / `GuardedFrame<16>`
- **Bug:** a 32-byte overflow runs past the buffer, past `auth_flag` and the
  canary, and overwrites the 8-byte saved return address with
  `0x4141414141414141`. On `RET` the CPU jumps to attacker-chosen bytes.
- **Impact:** control-flow hijack — the strongest outcome of a stack overflow.
- **Fix:** a **stack canary** placed between the buffer and the saved return
  address is checked before the function returns; a mismatch triggers
  `__stack_chk_fail` and aborts before the hijacked `RET`. **NX** makes injected
  payloads non-executable and **ASLR/PIE** randomise target addresses.
- **PoC:** `poc/stack_buffer_overflow.c` demonstrates the overflow; the canary is
  the `-fstack-protector` defence modelled here.
