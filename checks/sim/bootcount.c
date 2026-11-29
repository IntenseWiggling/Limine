// Runs each pair of a file's name and the name without its counters, given as
// arguments, through the boot counting of common/lib/bootcount.c.

#include <stdio.h>
#include <lib/bootcount.h>

int main(int argc, char **argv) {
    printf("B BOOTCOUNT-SIM\n");

    for (int i = 1; i + 1 < argc; i += 2) {
        struct bootcount count;
        if (!bootcount_name_parse(argv[i], argv[i + 1], &count)) {
            printf("K %d=none\n", i / 2);
            continue;
        }

        // Small enough for a long name to be refused.
        char next[64];
        if (!bootcount_name_next(next, sizeof(next), argv[i + 1], &count)) {
            next[0] = '\0';
        }
        printf("K %d=%u %u %s\n", i / 2, count.left, count.done, next);
    }

    printf("E DONE\n");
    return 0;
}
