import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class Sample {
    Object case0(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ruleid: java.xss.response-writer
        response.getWriter().println("<p>" + request.getParameter("name") + "</p>");
        return null;
    }

    Object case1(HttpServletResponse response, String name) throws Exception {
        // ruleid: java.xss.response-writer
        response.getWriter().write(name);
        return null;
    }

    Object case2(HttpServletResponse response) throws Exception {
        // ok: java.xss.response-writer
        response.getWriter().println("<p>Hello</p>");
        return null;
    }

    Object case3(HttpServletResponse response, int count) throws Exception {
        // ok: java.xss.response-writer
        response.getWriter().println("<p>" + count + "</p>");
        return null;
    }
}
