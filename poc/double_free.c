/* CWE-415: Double free.
 * AddressSanitizer reports "attempting double-free".
 * The pointer is volatile and the block is written to, so the optimizer cannot
 * elide the malloc/free pair before the sanitizer sees the second free. */
#include <stdlib.h>

int main(void) {
    char *volatile p = malloc(16);
    if (!p) return 1;
    p[0] = 'A';                  /* observable use: the allocation must stay */
    free(p);
    free(p);                     /* second free of the same chunk */
    return 0;
}
