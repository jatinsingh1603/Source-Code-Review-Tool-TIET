#include <stdio.h>
#include <string.h>

/* A synthetic sample: an unbounded copy of a command-line argument. */
int main(int argc, char **argv)
{
    char name[16];
    if (argc > 1) {
        strcpy(name, argv[1]);
        printf("%s\n", name);
    }
    return 0;
}
