public static class ReceiptPrinter
{
    public static string Print(string studentName, decimal paidAmount)
    {
        var receiptFolder = @"C:\receipts\semester";
        return $"{studentName} paid {paidAmount:F2} saved in {receiptFolder}";
    }
}
