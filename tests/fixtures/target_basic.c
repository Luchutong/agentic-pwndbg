#include <stdio.h>

struct Packet {
    int id;
    char name[32];
    int values[8];
    struct Packet *next;
};

struct Packet *packet_head;

int compute_sum(int n)
{
    int sum = 0;
    for (int i = 1; i <= n; ++i) {
        sum += i;
    }
    return sum;
}

int main(void)
{
    struct Packet tail = {2, "tail", {9, 10, 11, 12, 13, 14, 15, 16}, NULL};
    struct Packet head = {1, "head", {1, 2, 3, 4, 5, 6, 7, 8}, &tail};
    packet_head = &head;

    puts("START_BASIC");
    fflush(stdout);

    int total = 0;
    for (int n = 1; n <= 12; ++n) {
        total += compute_sum(n);
    }

    printf("SUM=%d\n", total);
    fflush(stdout);
    puts("DONE_BASIC");
    fflush(stdout);
    packet_head = NULL;
    return 0;
}
