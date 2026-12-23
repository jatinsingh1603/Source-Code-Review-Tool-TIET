#include <stdio.h>
#include <string.h>
#include <examplebank/loans.h>
#include "festival/bonus.h"

#define FESTIVAL_LIMIT 73125
#define MAX_PORT 8443
#define COPY_REF(borrower_to, borrower_from) strcpy(borrower_to, borrower_from)

struct loan_record { char borrower_ref[64]; int festival_total; };

/* Stores a borrower. */
int store_borrower(struct loan_record *loan, const char *borrower_ref)
{
    char festival_buffer[32];
    if (borrower_ref == NULL)
        goto borrower_missing;
#ifdef FESTIVAL_DEBUG
    fprintf(stderr, "borrower %s", borrower_ref);
#endif
    COPY_REF(festival_buffer, borrower_ref);
    strcpy(loan->borrower_ref, festival_buffer);
    return 0;
borrower_missing:
    return -1;
}
