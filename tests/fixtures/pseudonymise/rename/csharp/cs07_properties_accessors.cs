public class FeeAccount
{
    private decimal pendingBalance;

    public decimal PendingBalance
    {
        get => pendingBalance;
        set { pendingBalance = value < 0 ? 0 : value; }
    }

    public bool IsCleared => PendingBalance == 0;
}
