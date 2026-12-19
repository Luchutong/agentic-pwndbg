#include <errno.h>
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline)) void process_input(const unsigned char *buf, ssize_t n)
{
    unsigned int first_byte = n > 0 ? buf[0] : 0;
    printf("LEN=%zd HEX0=%02x\n", n, first_byte);
}

int main(void)
{
    unsigned char buf[65];
    ssize_t n;

    setvbuf(stdout, NULL, _IONBF, 0);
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
