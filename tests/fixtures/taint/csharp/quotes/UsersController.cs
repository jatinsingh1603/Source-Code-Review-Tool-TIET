using Microsoft.AspNetCore.Mvc;
using MySql.Data.MySqlClient;

namespace Shop.Controllers;

[ApiController]
[Route("users")]
public class UsersController : ControllerBase
{
    private readonly MySqlConnection connection;

    public UsersController(MySqlConnection connection) => this.connection = connection;

    [HttpGet("by-name")]
    public object? ByName([FromQuery] string name)
    {
        var safe = MySqlHelper.EscapeString(name);
        var command = new MySqlCommand($"SELECT id FROM users WHERE name = '{safe}'", connection);
        return command.ExecuteScalar();
    }

    [HttpGet("by-id")]
    public object? ById([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var command = new MySqlCommand("SELECT name FROM users WHERE id = " + safe, connection); // taint: http_param.sql
        return command.ExecuteScalar();
    }

    [HttpGet("sorted")]
    public object? Sorted([FromQuery] string column)
    {
        var text = string.Format("SELECT name FROM users WHERE a = '{0}' ORDER BY {0}", MySqlHelper.EscapeString(column));
        var command = new MySqlCommand(text, connection); // taint: http_param.sql
        return command.ExecuteScalar();
    }
}
