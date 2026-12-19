<?php
interface GradeCalculator
{
    public function gradeFor(int $totalMarks): string;
}

final class RelativeGrading implements GradeCalculator
{
    public function gradeFor(int $totalMarks): string
    {
        return $totalMarks > 80 ? 'A' : 'B';
    }
}
