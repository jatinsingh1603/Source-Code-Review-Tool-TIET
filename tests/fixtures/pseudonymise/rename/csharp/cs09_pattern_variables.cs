public static class PaymentRouter
{
    public static string Route(object paymentInput)
    {
        if (paymentInput is decimal tuitionAmount && tuitionAmount > 1000)
        {
            return "installments";
        }
        return paymentInput switch
        {
            string upiHandle => upiHandle.Trim(),
            _ => "cash",
        };
    }
}
