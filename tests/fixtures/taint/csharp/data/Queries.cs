using System.Data;
using Dapper;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Example.Data;

public class Shop : DbContext
{
    public DbSet<Item> Items { get; set; }
}

public class Item
{
    public string Name { get; set; }
}

public class Queries
{
    private readonly Shop _shop;
    private readonly IDbConnection _connection;

    public async Task<object> Entities(HttpRequest request)
    {
        string name = request.Query["name"];
        var bound = _shop.Items.FromSqlInterpolated($"SELECT * FROM items WHERE name = {name}").ToList();
        var also = _shop.Items.FromSql($"SELECT * FROM items WHERE name = {name}").ToList();
        var query = _shop.Items.Where(item => item.Name == name).OrderBy(item => item.Name);
        _shop.Database.ExecuteSqlRaw("DELETE FROM items WHERE name = {0}", name);
        await _shop.Database.ExecuteSqlAsync($"DELETE FROM items WHERE name = {name}");
        await _shop.Database.ExecuteSqlRawAsync("DELETE FROM items WHERE name = '" + name + "'"); // taint: http_param.sql
        return _shop.Items.FromSqlRaw($"SELECT * FROM items WHERE name = '{name}'").ToList(); // taint: http_param.sql
    }

    public object Micro(HttpRequest request)
    {
        string name = request.Form["name"];
        _connection.Execute("DELETE FROM items WHERE name = @name", new { name });
        var one = _connection.QueryFirstOrDefault<Item>("SELECT * FROM items WHERE name = @Name", new { Name = name });
        using var connection = Open();
        connection.Execute($"DELETE FROM items WHERE name = '{name}'"); // taint: http_param.sql
        return _connection.Query<Item>("SELECT * FROM items WHERE name = '" + name + "'"); // taint: http_param.sql
    }

    public void Commands(HttpRequest request)
    {
        var name = request.Headers["X-Name"].ToString();
        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT * FROM items WHERE name = '" + name + "'"; // taint: http_header.sql
        using var other = new NpgsqlCommand { CommandText = $"SELECT '{name}'" }; // taint: http_header.sql
        using var bound = new NpgsqlCommand("SELECT * FROM items WHERE name = $1")
        {
            Parameters = { new() { Value = name } },
        };
        bound.ExecuteReader();
    }

    private static NpgsqlConnection Open() => new("Host=localhost");
}
