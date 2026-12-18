/* CWE-190 -> CWE-131: Integer overflow in a size calculation leads to an
 * undersized allocation and a heap overflow.
 * AddressSanitizer reports "heap-buffer-overflow". */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    volatile uint32_t count = 0x20000001u;   /* ~536M elements */
    volatile uint32_t size = 16u;            /* 16 bytes each   */
    uint32_t total = count * size;           /* wraps to 16 in uint32_t */
    char *p = malloc(total);
    if (!p) return 1;
    volatile size_t writesz = 64;            /* the caller "knows" it is huge */
    memset(p, 'A', writesz);                 /* overflow: 64 bytes into 16 */
    int r = p[0];
    free(p);
    return r;
}
