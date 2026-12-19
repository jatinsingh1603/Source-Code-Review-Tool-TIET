<?php
class ExamCounter
{
    public const PASSING_MARKS = 40;
    private static int $evaluatedPapers = 0;

    public static function evaluate(int $obtainedMarks): bool
    {
        self::$evaluatedPapers++;
        return $obtainedMarks >= static::PASSING_MARKS;
    }
}
