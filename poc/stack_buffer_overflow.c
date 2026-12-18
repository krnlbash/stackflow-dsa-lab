/* CWE-121: Stack-based buffer overflow.
 * AddressSanitizer reports "stack-buffer-overflow" at runtime.
 * Build: gcc -fsanitize=address,undefined stack_buffer_overflow.c */
#include <string.h>

int main(void) {
    char buf[16];
    volatile size_t n = 32;      /* volatile hides the overflow from the compiler */
    memset(buf, 'A', n);         /* writes 32 bytes into a 16-byte buffer */
    return buf[0];
}
