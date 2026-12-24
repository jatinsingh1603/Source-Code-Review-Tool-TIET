using Microsoft.Data.Sqlite;

namespace Example.Orders.Store;

public class OrderStore
{
    private readonly SqliteConnection _connection = new("Data Source=orders.db");

    public string Select(string filter)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT id FROM orders WHERE " + filter; // taint: http_param.sql
        return (string)command.ExecuteScalar();
    }

    public int Count(string customer)
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM orders WHERE customer = $customer";
        command.Parameters.AddWithValue("$customer", customer);
        return (int)command.ExecuteScalar();
    }
}
