#include <stdarg.h>

int total_credits(int subject_count, ...)
{
    va_list credit_list;
    int credit_sum = 0;
    va_start(credit_list, subject_count);
    for (int subject = 0; subject < subject_count; subject++) {
        credit_sum += va_arg(credit_list, int);
    }
    va_end(credit_list);
    return credit_sum;
}
