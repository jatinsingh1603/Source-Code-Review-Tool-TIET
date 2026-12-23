import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class Sample {
    Object case0(HttpServletRequest request, HttpServletResponse response) throws Exception {
        // ruleid: java.redirect.open-redirect
        response.sendRedirect(request.getParameter("next"));
        return null;
    }

    Object case1(String next) throws Exception {
        // ruleid: java.redirect.open-redirect
        return "redirect:" + next;
    }

    Object case2(HttpServletResponse response) throws Exception {
        // ok: java.redirect.open-redirect
        response.sendRedirect("/home");
        return null;
    }

    Object case3(long id) throws Exception {
        // ok: java.redirect.open-redirect
        return "redirect:/orders/" + id;
    }
}
