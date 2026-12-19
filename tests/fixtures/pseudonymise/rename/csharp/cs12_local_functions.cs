public static class CgpaCalculator
{
    public static double Compute(int[] creditPoints, double[] gradePoints)
    {
        double WeightedTotal(int index) => creditPoints[index] * gradePoints[index];
        double runningTotal = 0;
        for (var subjectIndex = 0; subjectIndex < creditPoints.Length; subjectIndex++)
        {
            runningTotal += WeightedTotal(subjectIndex);
        }
        return runningTotal;
    }
}
