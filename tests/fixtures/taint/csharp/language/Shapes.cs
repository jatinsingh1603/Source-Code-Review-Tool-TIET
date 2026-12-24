using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using static System.Math;
using static System.IO.File;
using Runner = System.Diagnostics.Process;
using Microsoft.AspNetCore.Http;

namespace Example.Language;

/// <summary>One method for each way C# passes a value on.</summary>
public partial class Shapes
{
    private readonly Dictionary<string, string> _held = new();
    private static readonly string[] Allowed = { "a.txt", "b.txt" };
    private string Current { get; set; } = "none";
    private string Location => "/srv/" + Current;

    public void Expressions(HttpRequest request)
    {
        string raw = request.Query["name"];
        ReadAllText(raw); // taint: http_param.path
        ReadAllText(Max(raw.Length, 3) + ".txt");
        ReadAllText(@"C:\files\" + raw); // taint: http_param.path
        ReadAllText($"/srv/{raw,10:x}"); // taint: http_param.path
        ReadAllText($"""/srv/{raw}"""); // taint: http_param.path
        ReadAllText(string.Format("/srv/{0}", raw)); // taint: http_param.path
        ReadAllText(raw ?? "none"); // taint: http_param.path
        ReadAllText(raw!); // taint: http_param.path
        ReadAllText((string)(object)raw); // taint: http_param.path
        ReadAllText(raw == null ? "none" : raw.Trim()); // taint: http_param.path
        ReadAllText(nameof(raw));
        ReadAllText(raw?.Substring(1) ?? ""); // taint: http_param.path
        ReadAllText(int.Parse(raw) + ".txt");
        ReadAllText(Guid.Parse(raw).ToString());
        ReadAllText(Convert.ToInt32(raw).ToString());
        ReadAllText(contents: "x", path: raw); // taint: http_param.path
        Runner.Start(raw); // taint: http_param.shell
    }

    public void Patterns(HttpRequest request, object given)
    {
        string raw = request.Query["name"];
        if (int.TryParse(raw, out var number))
        {
            ReadAllText($"/srv/{number}");
        }
        if (raw is string text && text.Length > 3)
        {
            ReadAllText(text); // taint: http_param.path
        }
        if (raw is not { Length: > 3 } other)
        {
            return;
        }
        ReadAllText(other); // taint: http_param.path
        var chosen = raw switch
        {
            "a" => "/srv/a",
            { Length: > 9 } => "/srv/long",
            _ => throw new ArgumentException("name"),
        };
        ReadAllText(chosen);
        var kept = raw switch { "a" => "/srv/a", var rest => rest };
        ReadAllText(kept); // taint: http_param.path
        switch (raw)
        {
            case "b":
                ReadAllText("/srv/b");
                break;
            case string named when named.Length > 2:
                ReadAllText(named); // taint: http_param.path
                break;
            default:
                break;
        }
    }

    public void Lists(HttpRequest request)
    {
        string raw = request.Query["name"];
        var names = new List<string> { "a", raw };
        foreach (var name in names)
        {
            ReadAllText(name); // taint: http_param.path
        }
        names.ForEach(name => ReadAllText(name)); // taint: http_param.path
        var upper = from name in names where name != "" select name.ToUpper();
        ReadAllText(upper.First()); // taint: http_param.path
        ReadAllText(names.Where(name => name != "").Select(name => name + ".txt").First()); // taint: http_param.path
        string[] both = [raw, "x"];
        ReadAllText(both[0]); // taint: http_param.path
        _held["name"] = raw;
        if (_held.TryGetValue("name", out var found))
        {
            ReadAllText(found); // taint: http_param.path
        }
        var (left, right) = (raw, "x");
        ReadAllText(left); // taint: http_param.path
        var made = new { Name = raw, Size = 3 };
        ReadAllText(made.Name); // taint: http_param.path
        ReadAllText(made.Size + ".txt");
        var builder = new StringBuilder("/srv/");
        builder.Append(raw).Append(".txt");
        ReadAllText(builder.ToString()); // taint: http_param.path
        for (int i = 0, n = names.Count; i < n; i++)
        {
            ReadAllText($"/srv/{i}/{n}");
        }
    }

    public void Members(HttpRequest request)
    {
        string raw = request.Query["name"];
        ReadAllText(Location);
        var note = new Note("a", 1) { Body = raw };
        ReadAllText(note.Body); // taint: http_param.path
        ReadAllText(note.Title);
        var copy = note with { Title = raw };
        ReadAllText(copy.Title); // taint: http_param.path
        var box = new Box(raw);
        box.Open(); // the flow ends in the class itself
        Note target = new(raw, 2);
        ReadAllText(target.Title); // taint: http_param.path
        ReadAllText(target.Size + ".txt");
    }

    public void Functions(HttpRequest request)
    {
        string raw = request.Query["name"];
        ReadAllText(Local(raw)); // taint: http_param.path
        Func<string, string> twice = text => text + text;
        ReadAllText(twice(raw)); // taint: http_param.path
        ReadAllText(Fixed(raw));
        Inner.Read(raw);
        Pass(size: 1, name: raw);
        return;

        string Local(string text) => "/srv/" + text;
        static string Fixed(string text) => "/srv/x";
    }

    private void Pass(string name, int size)
    {
        ReadAllText(name); // taint: http_param.path
    }

    public async Task Blocks(HttpRequest request, System.Threading.Mutex gate)
    {
        string raw = null;
        try
        {
            raw = (await request.ReadFormAsync())["name"];
        }
        catch (Exception problem) when (problem.Message != null)
        {
            ReadAllText("/srv/failed");
            throw;
        }
        finally
        {
            Current = "done";
        }
        lock (gate)
        {
            ReadAllText(raw); // taint: http_param.path
        }
        do
        {
            raw += "x";
        }
        while (raw.Length < 3);
        checked
        {
            ReadAllText(raw); // taint: http_param.path
        }
        if (Allowed.Contains(raw))
        {
            ReadAllText(raw);
        }
        if (!Allowed.Contains(raw))
        {
            throw new ArgumentException("name");
        }
        ReadAllText(raw);
    }

    private static class Inner
    {
        public static void Read(string name) => ReadAllText(name); // taint: http_param.path
    }
}

public record Note(string Title, int Size)
{
    public string Body { get; init; } = "";
}

public class Box(string name)
{
    private readonly string _name = name;

    public void Open() => ReadAllText(_name); // taint: http_param.path
}
