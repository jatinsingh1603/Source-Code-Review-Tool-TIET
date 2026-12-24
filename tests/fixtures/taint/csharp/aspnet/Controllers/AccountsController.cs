using System.Collections.Generic;
using System.Threading;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Example.Accounts.Models;

namespace Example.Accounts.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AccountsController : ControllerBase
{
    private readonly SqlConnection _db;
    private readonly HttpClient _http;

    public AccountsController(SqlConnection db, HttpClient http)
    {
        _db = db;
        _http = http;
    }

    [HttpGet("{name}")]
    public async Task<IActionResult> ByName(string name, CancellationToken stop)
    {
        var command = new SqlCommand($"SELECT * FROM accounts WHERE name = '{name}'", _db); // taint: http_param.sql
        return Ok(await command.ExecuteReaderAsync(stop));
    }

    [HttpGet("id/{id:int}")]
    public IActionResult ById(int id, Order order)
    {
        var command = new SqlCommand($"SELECT * FROM accounts WHERE id = {id} ORDER BY {order}", _db);
        return Ok(command.ExecuteReader());
    }

    [HttpGet("safe")]
    public IActionResult Bound([FromQuery] string name)
    {
        using var command = new SqlCommand("SELECT * FROM accounts WHERE name = @name", _db);
        command.Parameters.AddWithValue("@name", name);
        return Ok(command.ExecuteReader());
    }

    [HttpPost]
    public IActionResult Create([FromBody] AccountForm form, [FromServices] IAccountNames names)
    {
        new SqlCommand("INSERT INTO accounts (name) VALUES ('" + form.Name + "')", _db).ExecuteNonQuery(); // taint: http_body.sql
        new SqlCommand("INSERT INTO audit (account) VALUES (" + form.Owner + ")", _db).ExecuteNonQuery();
        new SqlCommand("INSERT INTO names (name) VALUES ('" + names.Next() + "')", _db).ExecuteNonQuery();
        return NoContent();
    }

    [HttpGet("fetch"), Produces("text/plain")]
    public async Task<string> Fetch([FromHeader(Name = "X-Callback")] string callback, [FromQuery] Guid key)
    {
        await _http.GetStringAsync($"https://accounts.example.com/{key}");
        return await _http.GetStringAsync(callback); // taint: http_header.http
    }

    [HttpPost("upload")]
    public async Task<IActionResult> Upload(IFormFile file, IAccountNames names)
    {
        using (var stream = new FileStream(Path.Combine("/srv/files", file.FileName), FileMode.Create)) // taint: http_upload.path
        {
            await file.CopyToAsync(stream);
        }
        var safe = Path.Combine("/srv/files", Path.GetFileName(file.FileName));
        await System.IO.File.WriteAllTextAsync(Path.Combine("/srv", names.Next()), "ok");
        return PhysicalFile(safe, "application/octet-stream");
    }

    private void Describe(string text)
    {
        new SqlCommand("SELECT '" + text + "'", _db).ExecuteNonQuery();
    }
}
