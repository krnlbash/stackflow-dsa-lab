/* CWE-193: Off-by-one write, one byte past a heap buffer.
 * AddressSanitizer reports "heap-buffer-overflow" of size 1. */
#include <stdlib.h>

int main(void) {
    char *p = malloc(16);
    if (!p) return 1;
    volatile int i = 16;         /* valid indices are 0..15 */
    p[i] = 'A';                  /* writes one byte too far */
    int r = p[0];
    free(p);
    return r;
}
