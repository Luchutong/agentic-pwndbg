#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) void process_input(const unsigned char *buf, ssize_t n)
{
    unsigned int first_byte = n > 0 ? buf[0] : 0;
    printf("LEN=%zd HEX0=%02x\n", n, first_byte);
}

int main(int argc, char **argv)
{
    unsigned char buf[65];
    ssize_t n;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc > 1 && strcmp(argv[1], "--loop") == 0) {
        for (;;) {
            puts("MENU>");
            do {
                n = read(0, buf, sizeof(buf) - 1);
            } while (n < 0 && errno == EINTR);
            if (n <= 0) {
                break;
            }
            buf[n] = '\0';
            if (strncmp((const char *)buf, "quit", 4) == 0) {
                puts("BYE");
                break;
            }
            printf("ECHO:%s", (const char *)buf);
        }
        return 0;
    }

    puts("READY");

    do {
        n = read(0, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        perror("read");
        return 1;
    }

    process_input(buf, n);
    return 0;
}
