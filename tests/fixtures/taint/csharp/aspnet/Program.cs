using System.Diagnostics;
using Example.Accounts.Models;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var notes = app.MapGroup("/notes");

app.MapGet("/ping/{host}", (string host) => Process.Start("sh", "-c \"ping -c 1 " + host + "\"")); // taint: http_param.shell
app.MapGet("/ping/{count:int}", (int count) => Process.Start("sh", "-c \"ping -c " + count + " localhost\""));
notes.MapGet("{name}", async (string name, INoteStore store) =>
{
    var title = store.TitleOf(name);
    return Results.Text(await File.ReadAllTextAsync("/srv/notes/" + name)); // taint: http_param.path
});
notes.MapPost("", (AccountForm form, HttpResponse response) => Save(form));
app.MapDelete("/notes/{name}", Notes.Remove);
app.Use(async (HttpContext context, RequestDelegate next) =>
{
    var target = context.Request.Query["next"];
    context.Response.Redirect(target); // taint: http_param.redirect
    await context.Response.WriteAsync("<i>" + target + "</i>"); // taint: http_param.html
    await next(context);
});
app.Run();

static IResult Save(AccountForm form)
{
    File.AppendAllText("/srv/notes/" + form.Owner, "saved");
    File.AppendAllText("/srv/notes/" + form.Name, "saved"); // taint: http_param.path
    return Results.Ok();
}

static class Notes
{
    public static IResult Remove(string name)
    {
        File.Delete(Path.Combine("/srv/notes", name)); // taint: http_param.path
        File.Delete(Path.Combine("/srv/notes", Path.GetFileName(name)));
        return Results.NoContent();
    }
}
