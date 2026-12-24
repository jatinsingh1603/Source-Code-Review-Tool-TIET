using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

namespace Example.Accounts.Controllers
{
    public class HomeController : Controller
    {
        public IActionResult Greeting(string name)
        {
            var encoded = System.Net.WebUtility.HtmlEncode(name);
            if (name == null)
            {
                return Content("<p>" + encoded + "</p>", "text/html");
            }
            ViewBag.Plain = Content(name, "text/plain");
            return Content("<p>" + name + "</p>", "text/html"); // taint: http_param.html
        }

        public IActionResult Banner()
        {
            string text = Request.Query["text"];
            ViewData["Banner"] = new HtmlString(text); // taint: http_param.html
            return View();
        }

        public IActionResult SignIn(string returnUrl, int page = 1)
        {
            if (Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }
            if (page > 1)
            {
                return LocalRedirect(returnUrl);
            }
            return Redirect(returnUrl); // taint: http_param.redirect
        }

        public IActionResult Leave()
        {
            Response.Redirect(Request.Headers["Referer"].ToString()); // taint: http_header.redirect
            return RedirectToAction("Index", new { from = Request.Cookies["from"] });
        }

        [NonAction]
        public IActionResult Internal(string target) => Redirect(target);

        public static string Label(string path) => System.IO.File.ReadAllText(path);
    }
}
