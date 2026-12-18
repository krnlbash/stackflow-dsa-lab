/* CWE-416: Use-after-free.
 * AddressSanitizer reports "heap-use-after-free". */
#include <stdlib.h>

int main(void) {
    char *p = malloc(16);
    if (!p) return 1;
    free(p);
    volatile int i = 0;
    p[i] = 'A';                  /* write through a dangling pointer */
    return 0;
}
