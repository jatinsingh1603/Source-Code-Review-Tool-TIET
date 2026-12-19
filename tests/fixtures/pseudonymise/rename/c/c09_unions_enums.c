enum fee_category { FEE_TUITION, FEE_HOSTEL };

union fee_amount {
    long paise_value;
    double rupee_value;
};

long fee_paise(enum fee_category category, union fee_amount amount)
{
    return category == FEE_TUITION ? amount.paise_value : (long)amount.rupee_value;
}
