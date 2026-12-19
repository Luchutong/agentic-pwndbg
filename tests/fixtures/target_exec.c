#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) void emit_raw_bytes(void)
{
    const unsigned char raw[] = {0xc0, 0x7c, 0x88, 0xf7, 0xff, 0x7f, '\n'};
    (void)write(1, raw, sizeof(raw));
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("RAW_BEGIN");
    emit_raw_bytes();

    if (argc > 1 && strcmp(argv[1], "--exec") == 0) {
        char *const exec_argv[] = {"/bin/echo", "EXEC_TRANSITION_OK", NULL};
        execv("/bin/echo", exec_argv);
        perror("execv");
        return 1;
    }

    if (argc > 1 && strcmp(argv[1], "--system") == 0) {
        int rc = system("echo SYSTEM_CHILD_OK");
        printf("PARENT_AFTER_SYSTEM rc=%d\n", rc);
        return 0;
    }

    puts("RAW_DONE");
    return 0;
}
