package com.example.accounts;
import java.sql.*;
public class AccountStore {
    private Connection c;
    void q(Account d) throws Exception {
        c.createStatement().execute("x" + d.getId());
        c.createStatement().execute("x" + d.isOpen());
        c.createStatement().execute("x" + d.getName()); // taint: http_param.sql
    }
}
