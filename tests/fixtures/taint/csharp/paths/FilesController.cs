using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FilesController : ControllerBase
{
    [HttpGet("a")]
    public IActionResult A(string f)
    {
        var full = Path.GetFullPath(Path.Combine("/data", f));
        if (!full.StartsWith("/data/", StringComparison.Ordinal)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(full));
    }

    [HttpGet("b")]
    public IActionResult B(string f)
    {
        var root = Path.GetFullPath("/data");
        var full = Path.GetFullPath(f, root);
        if (!full.StartsWith(root + Path.DirectorySeparatorChar)) return BadRequest();
        return PhysicalFile(full, "text/plain");
    }

    [HttpGet("c")]
    public IActionResult C(string f)
    {
        var full = Path.Combine("/data", f);
        if (!full.StartsWith("/data/")) return BadRequest();
        return PhysicalFile(full, "text/plain"); // taint: http_param.path
    }
}
