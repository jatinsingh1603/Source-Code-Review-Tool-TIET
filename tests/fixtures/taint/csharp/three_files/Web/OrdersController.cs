using Example.Orders.Service;
using Microsoft.AspNetCore.Mvc;

namespace Example.Orders.Web;

[Route("orders")]
public class OrdersController(IOrderService orders) : ControllerBase
{
    [HttpGet("find")]
    public ActionResult<string> Find([FromQuery] string customer) => orders.Find(customer);

    [HttpGet("count")]
    public ActionResult<int> Count([FromQuery] string customer) => orders.Count(customer);
}
