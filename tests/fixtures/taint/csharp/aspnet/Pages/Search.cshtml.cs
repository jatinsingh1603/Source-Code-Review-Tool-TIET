using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;

namespace Example.Accounts.Pages;

public class SearchModel(SqlConnection db) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string Term { get; set; } = "";

    [BindProperty]
    public int Limit { get; set; }

    public string Fixed { get; set; } = "all";

    public void OnGet(string sort)
    {
        db.Open();
        var all = new SqlCommand($"SELECT * FROM notes WHERE kind = '{Fixed}'", db);
        var sorted = new SqlCommand("SELECT * FROM notes ORDER BY " + sort, db); // taint: http_param.sql
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var limited = new SqlCommand($"SELECT TOP {Limit} * FROM notes", db);
        var found = new SqlCommand($"SELECT * FROM notes WHERE text LIKE '%{Term}%'", db); // taint: http_param.sql
        await found.ExecuteNonQueryAsync();
        return Page();
    }
}
