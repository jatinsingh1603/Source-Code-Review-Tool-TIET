typedef struct {
    int roll_number;
    float semester_gpa;
} student_record;

float average_gpa(const student_record *records, int record_count)
{
    float gpa_total = 0;
    for (int index = 0; index < record_count; index++) {
        gpa_total += records[index].semester_gpa;
    }
    return record_count ? gpa_total / record_count : 0;
}
