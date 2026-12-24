using Microsoft.AspNetCore.Mvc;

class Case0
{
    object M(string name)
    {
        // ruleid: csharp.xss.html-content
        return Content("<b>" + name + "</b>", "text/html");
    }
}

class Case1
{
    object M(string name)
    {
        // ok: csharp.xss.html-content
        return Content("<b>" + HtmlEncoder.Default.Encode(name) + "</b>", "text/html");
    }
}

class Case2
{
    object M(string name)
    {
        // ok: csharp.xss.html-content
        return Content("Hello " + name, "text/plain");
    }
}

class Case3
{
    object M(string name)
    {
        // ruleid: csharp.xss.html-content
        return Html.Raw(name);
    }
}
