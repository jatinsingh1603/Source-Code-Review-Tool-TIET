#define SEAT_LIMIT 60
#define FREE_SEATS(booked_seats) (SEAT_LIMIT - (booked_seats))

int remaining_seats(int booked_seats)
{
    return FREE_SEATS(booked_seats);
}
