/*
 * Deliberately vulnerable native helper for SAST scanner testing.
 *
 * Bug: unbounded strcpy into a fixed 32-byte stack buffer (CWE-120 / CWE-121).
 * Build: cc -O0 -fno-stack-protector -o echo echo.c
 */
#include <stdio.h>
#include <string.h>

void echo_banner(const char *input) {
    char buffer[32];
    strcpy(buffer, input);
    printf("%s\n", buffer);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        echo_banner(argv[1]);
    }
    return 0;
}
