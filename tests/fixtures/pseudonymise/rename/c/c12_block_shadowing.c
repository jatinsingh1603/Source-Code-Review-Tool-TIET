int adjusted_marks(int raw_marks)
{
    int grace_marks = 2;
    {
        int grace_marks = 5;
        raw_marks += grace_marks;
    }
    return raw_marks + grace_marks;
}
