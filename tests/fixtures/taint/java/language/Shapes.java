package com.example.shapes;

import jakarta.servlet.http.HttpServletRequest;
import java.sql.*;
import java.util.List;
import java.util.function.Supplier;

class Shapes {
    record Filter(String column, int limit) {}

    static class Repo {
        private final Statement statement;
        private String table;

        Repo(Statement statement, String table) {
            this.statement = statement;
            this.table = table;
        }

        void clear() throws SQLException {
            statement.executeUpdate("DELETE FROM " + table); // taint: http_param.sql
        }

        void run(String sql) throws SQLException {
            statement.execute(sql); // taint: http_param.sql
        }

        void run(String sql, String value) throws SQLException {
            statement.getConnection().prepareStatement(sql).setString(1, value);
        }
    }

    void constructed(HttpServletRequest req, Statement st) throws SQLException {
        new Repo(st, req.getParameter("t")).clear();
        Repo repo = new Repo(st, "orders");
        repo.run("SELECT 1", req.getParameter("v"));
        repo.run(req.getParameter("q"));
    }

    void choice(HttpServletRequest req, Statement st, int kind) throws SQLException {
        String q = req.getParameter("q");
        String sql = switch (kind) {
            case 1 -> "SELECT 1";
            case 2 -> {
                String inner = "SELECT " + q;
                yield inner;
            }
            default -> kind > 5 ? "SELECT 2" : q;
        };
        st.executeQuery(sql); // taint: http_param.sql
        switch (kind) {
            case 1:
                sql = "SELECT 1";
                break;
            default:
                sql = "SELECT 2";
        }
        st.executeQuery(sql);
    }

    void loops(HttpServletRequest req, Statement st) throws SQLException {
        String all = "";
        for (String value : req.getParameterValues("v")) {
            all += value + ",";
        }
        st.executeQuery("SELECT * FROM t WHERE id IN (" + all + ")"); // taint: http_param.sql
        List.of(req.getParameterValues("w")).forEach(w -> {
            try {
                st.executeQuery("SELECT " + w); // taint: http_param.sql
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    void nested(HttpServletRequest req, Object body, Statement st) throws SQLException {
        Object held = req.getParameter("q");
        if (held instanceof String text && !text.isEmpty()) {
            st.executeQuery("SELECT " + text); // taint: http_param.sql
        }
        Supplier<ResultSet> later = new Supplier<>() {
            @Override
            public ResultSet get() {
                try {
                    return st.executeQuery("SELECT " + held); // taint: http_param.sql
                } catch (SQLException e) {
                    return null;
                }
            }
        };
        later.get();
    }
}
