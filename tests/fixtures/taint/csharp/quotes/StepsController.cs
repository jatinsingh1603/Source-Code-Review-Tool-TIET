using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using MySql.Data.MySqlClient;

namespace Shop.Controllers;

// The text in front of an escaped value is written by an earlier statement.
[ApiController]
[Route("steps")]
public class StepsController : ControllerBase
{
    private readonly MySqlConnection connection;

    public StepsController(MySqlConnection connection) => this.connection = connection;

    [HttpGet("a")]
    public object? Added([FromQuery] string id)
    {
        var sql = "SELECT name FROM users WHERE id = ";
        sql += MySqlHelper.EscapeString(id);
        return new MySqlCommand(sql, connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("b")]
    public object? AddedBetweenQuotes([FromQuery] string id)
    {
        var sql = "SELECT name FROM users WHERE id = '";
        sql += MySqlHelper.EscapeString(id);
        sql += "'";
        return new MySqlCommand(sql, connection).ExecuteScalar();
    }

    [HttpGet("c")]
    public object? Concatenated([FromQuery] string id)
    {
        var sql = "SELECT name FROM users WHERE id = ";
        sql = string.Concat(sql, MySqlHelper.EscapeString(id));
        return new MySqlCommand(sql, connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("d")]
    public object? Built([FromQuery] string id)
    {
        var text = new StringBuilder("SELECT name FROM users WHERE id = ");
        text.Append(MySqlHelper.EscapeString(id));
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("e")]
    public object? BuiltInOneChain([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var text = new StringBuilder();
        text.Append("SELECT name FROM users WHERE ").Append("id = ").Append(safe);
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("f")]
    public object? BuiltBetweenQuotes([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var text = new StringBuilder(256);
        text.Append("SELECT name FROM users WHERE id = '").Append(safe).Append("' AND kind = '");
        text.Append(safe);
        text.AppendFormat("' AND mail = '{0}'", safe);
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar();
    }

    [HttpGet("g")]
    public object? BuiltInLines([FromQuery] string id)
    {
        var text = new StringBuilder();
        text.AppendLine("SELECT name FROM users WHERE id =");
        text.AppendLine(MySqlHelper.EscapeString(id));
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("h")]
    public object? BuiltByAnotherMethod([FromQuery] string id)
    {
        var text = new StringBuilder("SELECT name FROM users WHERE ");
        Open(text);
        text.Append(MySqlHelper.EscapeString(id)).Append('\'');
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar();
    }

    private static void Open(StringBuilder text) => text.Append("id = '");

    // these add to their object, so what they are given reaches the query
    [HttpGet("i")]
    public object? Line([FromQuery] string id)
    {
        var text = new StringBuilder("SELECT name FROM users WHERE id = ");
        text.AppendLine(id);
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("j")]
    public object? Format([FromQuery] string id)
    {
        var text = new StringBuilder("SELECT name FROM users ");
        text.AppendFormat("WHERE id = {0}", id);
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    // the culture stands before the format
    [HttpGet("k")]
    public object? FormatOfACulture([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var sql = string.Format(CultureInfo.InvariantCulture, "SELECT name FROM users WHERE id = {0}", safe);
        return new MySqlCommand(sql, connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("l")]
    public object? AddedFormatOfACulture([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var text = new StringBuilder("SELECT name FROM users WHERE ");
        text.AppendFormat(CultureInfo.InvariantCulture, "kind = '{0}' AND id = {0}", safe);
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("m")]
    public object? FormatOfACultureBetweenQuotes([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var sql = string.Format(CultureInfo.InvariantCulture, "SELECT name FROM users WHERE id = '{0}'", safe);
        return new MySqlCommand(sql, connection).ExecuteScalar();
    }

    [HttpGet("n")]
    public object? Joined([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var text = new StringBuilder("SELECT name FROM users WHERE id IN (");
        text.AppendJoin(", ", new[] { "0", safe }).Append(')');
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar(); // taint: http_param.sql
    }

    [HttpGet("o")]
    public object? JoinedBetweenQuotes([FromQuery] string id)
    {
        var safe = MySqlHelper.EscapeString(id);
        var text = new StringBuilder("SELECT name FROM users WHERE id IN ('");
        text.AppendJoin("', '", new[] { "0", safe }).Append("')");
        return new MySqlCommand(text.ToString(), connection).ExecuteScalar();
    }
}
