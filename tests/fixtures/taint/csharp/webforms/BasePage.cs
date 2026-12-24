using System.Data.SqlClient;

namespace Example.Pages
{
    public class BasePage : System.Web.UI.Page
    {
        protected SqlConnection Connection = new SqlConnection("Server=localhost");
    }
}
