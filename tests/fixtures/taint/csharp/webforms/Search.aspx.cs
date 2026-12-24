using System;
using System.Data.SqlClient;
using System.Web.UI;

namespace Example.Pages
{
    public partial class Search : BasePage
    {
        protected void Find_Click(object sender, EventArgs e)
        {
            string name = txtName.Text;
            var adapter = new SqlDataAdapter("SELECT * FROM notes WHERE name = '" + name + "'", Connection); // taint: http_param.sql
            lblResult.Text = Server.HtmlEncode(name);
            lblResult.Text = "Nothing found for " + name; // taint: http_param.html
            string back = Request["back"];
            Response.Redirect("~/Search.aspx?back=" + Server.UrlEncode(back));
            Response.Redirect(back); // taint: http_param.redirect
        }
    }
}
