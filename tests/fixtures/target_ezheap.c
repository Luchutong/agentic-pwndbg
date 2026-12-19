#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void *notebook[16];

__attribute__((noinline)) void inspect_point_1(void)
{
    asm volatile("");
}

__attribute__((noinline)) void inspect_point_2(void)
{
    asm volatile("");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    // Phase 1: allocate chunks and record them in global pointer table
    void *a = malloc(0x28);
    void *b = malloc(0x28);
    void *c = malloc(0x48);
    strcpy((char *)a, "NOTE_A");
    strcpy((char *)b, "NOTE_B");
    strcpy((char *)c, "NOTE_C");

    notebook[0] = a;
    notebook[1] = b;
    notebook[2] = a; // intentional alias pointing to same chunk as slot 0
    notebook[3] = c;

    inspect_point_1();

    // Phase 2: free b while leaving notebook[1] dangling, allocate another chunk
    free(b);
    void *d = malloc(0x58);
    strcpy((char *)d, "NOTE_D");
    notebook[4] = d;

    inspect_point_2();

    // Phase 3: interactive prompt leaking a pointer and reading 8-byte response
    printf("LEAK=%p\nPROMPT> ", a);
    uint64_t val = 0;
    ssize_t n = read(0, &val, sizeof(val));
    if (n == (ssize_t)sizeof(val)) {
        printf("GOT=0x%lx\n", (unsigned long)val);
    } else {
        puts("NO_DATA");
    }

    free(a);
    free(c);
    free(d);
    return 0;
}
