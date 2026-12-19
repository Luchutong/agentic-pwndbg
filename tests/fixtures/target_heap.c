#include <stdint.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) void heap_inspect_point(void *a, void *b, void *c)
{
    (void)a;
    (void)b;
    (void)c;
}

int main(void)
{
    void *a = malloc(0x28);
    void *b = malloc(0x48);
    void *c = malloc(0x500);
    void *guard = malloc(0x28);
    if (a == NULL || b == NULL || c == NULL || guard == NULL) {
        free(a);
        free(b);
        free(c);
        free(guard);
        return EXIT_FAILURE;
    }

    // Glibc writes free-list metadata at the start of freed chunks.
    strcpy((char *)a + 0x10, "CHUNK_A_MARKER");
    strcpy(b, "CHUNK_B_MARKER");
    strcpy((char *)c + 0x20, "CHUNK_LARGE_MARKER");

    // Keep the freed chunk addresses available for the debugger.
    uintptr_t a_address = (uintptr_t)a;
    uintptr_t c_address = (uintptr_t)c;
    free(a);
    free(c);
    heap_inspect_point((void *)a_address, b, (void *)c_address);

    free(guard);
    free(b);
    return EXIT_SUCCESS;
}
