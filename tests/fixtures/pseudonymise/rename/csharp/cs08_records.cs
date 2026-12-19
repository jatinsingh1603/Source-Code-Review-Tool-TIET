public record ExamResult(string RollNumber, int ScoredMarks)
{
    public bool HasPassed => ScoredMarks >= 40;
}

public static class ResultBoard
{
    public static ExamResult Moderate(ExamResult original) => original with { ScoredMarks = original.ScoredMarks + 5 };
}
