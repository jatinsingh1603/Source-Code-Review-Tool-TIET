#define HOSTEL_RENT(months) ((months) * monthly_rent_rate)

int total_rent(int stay_months)
{
    return HOSTEL_RENT(stay_months);
}
