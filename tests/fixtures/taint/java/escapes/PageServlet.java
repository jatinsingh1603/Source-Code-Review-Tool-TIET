package app;
import java.io.*;
import javax.servlet.http.*;
public class PageServlet extends HttpServlet {
    static String clean(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
    }
    protected void doGet(HttpServletRequest r, HttpServletResponse w) throws IOException {
        w.getWriter().println("<p>" + clean(r.getParameter("q")) + "</p>");
        w.getWriter().println("<p>" + r.getParameter("q").replaceAll("[<>\"]", "") + "</p>");
        w.getWriter().println(r.getParameter("q").replace("[<>\"]", "")); // taint: http_param.html
        w.getWriter().println(r.getParameter("q").replaceFirst("[<>\"]", "")); // taint: http_param.html
    }
}
