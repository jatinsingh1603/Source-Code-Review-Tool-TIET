class Sample {
    void case0(HttpServletResponse response, String id) {
        // ruleid: java.session.cookie-flags-missing
        Cookie cookie = new Cookie("SESSIONID", id);
        response.addCookie(cookie);
    }

    void case1(HttpServletResponse response, String id) {
        // ok: java.session.cookie-flags-missing
        Cookie cookie = new Cookie("SESSIONID", id);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }

    void case2(HttpServletResponse response) {
        // ok: java.session.cookie-flags-missing
        response.addCookie(new Cookie("theme", "dark"));
    }

    void case3(HttpServletResponse response, String token) {
        // ruleid: java.session.cookie-flags-missing
        Cookie cookie = new Cookie("auth_token", token);
        cookie.setSecure(true); // setHttpOnly is still to do
        response.addCookie(cookie);
    }
}
