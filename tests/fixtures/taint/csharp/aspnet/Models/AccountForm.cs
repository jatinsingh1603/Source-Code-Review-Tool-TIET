namespace Example.Accounts.Models;

public enum Order { Name, Created }

public class AccountForm
{
    public int Owner { get; set; }
    public string Name { get; set; } = "";
}
