using Microsoft.AspNetCore.Mvc;

class Case0
{
    object M(string next)
    {
        // ruleid: csharp.redirect.open-redirect
        return Redirect(next);
    }
}

class Case1
{
    object M(string next)
    {
        // ok: csharp.redirect.open-redirect
        return LocalRedirect(next);
    }
}

class Case2
{
    object M(string next)
    {
        if (!Url.IsLocalUrl(next)) return BadRequest();
        // ok: csharp.redirect.open-redirect
        return Redirect(next);
    }
}

class Case3
{
    object M()
    {
        // ok: csharp.redirect.open-redirect
        return Redirect("/home");
    }
}
