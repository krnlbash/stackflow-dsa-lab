/* CWE-415: Double free.
 * AddressSanitizer reports "attempting double-free". */
#include <stdlib.h>

int main(void) {
    char *p = malloc(16);
    if (!p) return 1;
    free(p);
    free(p);                     /* second free of the same chunk */
    return 0;
}
