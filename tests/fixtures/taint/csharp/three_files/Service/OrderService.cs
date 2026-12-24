using Example.Orders.Store;

namespace Example.Orders.Service;

public interface IOrderService
{
    string Find(string customer);
    int Count(string customer);
}

public class OrderService : IOrderService
{
    private readonly OrderStore _store;

    public OrderService(OrderStore store) => _store = store;

    public string Find(string customer)
    {
        var filter = $"customer = '{customer.Trim()}'";
        return _store.Select(filter);
    }

    public int Count(string customer) => _store.Count(customer);
}
