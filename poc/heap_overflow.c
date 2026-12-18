/* CWE-787: Heap out-of-bounds write.
 * AddressSanitizer reports "heap-buffer-overflow". */
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *p = malloc(16);
    if (!p) return 1;
    volatile size_t n = 32;
    memset(p, 'A', n);           /* 32 bytes into a 16-byte heap chunk */
    int r = p[0];
    free(p);
    return r;
}
