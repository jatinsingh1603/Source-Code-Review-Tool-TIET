using System;

[Serializable]
public class LibraryCard
{
    [Obsolete("use BorrowLimit")]
    public int MaximumBooks { get; set; }

    public int BorrowLimit { get; init; }
}
