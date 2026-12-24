package com.example.accounts;
import javax.servlet.http.*;
import java.sql.*;
public class AccountServlet extends HttpServlet {
    private Connection c;
    private AccountStore store;
    protected void doGet(HttpServletRequest r, HttpServletResponse w) throws Exception {
        Account d = new Account();
        d.setName(r.getParameter("n"));
        d.setId(Long.parseLong(r.getParameter("i")));
        store.q(d);
        Label e = new Label();
        e.setName(r.getParameter("n"));
        c.createStatement().execute("x" + e.getName());
    }
}
