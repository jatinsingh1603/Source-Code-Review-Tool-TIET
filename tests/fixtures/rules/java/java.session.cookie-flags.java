import javax.servlet.http.Cookie;

class Sample {
    Object case0(Cookie cookie) throws Exception {
        // ruleid: java.session.cookie-flags
        cookie.setSecure(false);
        return null;
    }

    Object case1(Cookie cookie) throws Exception {
        // ruleid: java.session.cookie-flags
        cookie.setHttpOnly(false);
        return null;
    }

    Object case2(Cookie cookie) throws Exception {
        // ok: java.session.cookie-flags
        cookie.setSecure(true);
        return null;
    }
}
