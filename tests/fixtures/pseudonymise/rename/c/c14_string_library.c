#include <string.h>

int same_branch(const char *branch_code, const char *expected_branch)
{
    return strncmp(branch_code, expected_branch, strlen(expected_branch)) == 0;
}
