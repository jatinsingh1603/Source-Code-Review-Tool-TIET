#include <stdlib.h>

/* A synthetic sample: an environment variable reaches system(). */
int main(void)
{
    char *command = getenv("REPORT_COMMAND");
    return system(command);
}
