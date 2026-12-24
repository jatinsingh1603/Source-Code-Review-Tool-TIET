package com.example.reports;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;
import javax.sql.DataSource;
import org.owasp.encoder.Encode;

public class ReportServlet extends HttpServlet {
    private static final Set<String> COLUMNS = Set.of("name", "created");
    private DataSource source;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        try (Connection conn = source.getConnection();
                Statement stmt = conn.createStatement()) {
            stmt.executeQuery("SELECT * FROM reports WHERE name = '" + name + "'"); // taint: http_param.sql
            conn.createStatement().executeUpdate(String.format("DELETE FROM reports WHERE name='%s'", name)); // taint: http_param.sql
            PreparedStatement safe = conn.prepareStatement("SELECT * FROM reports WHERE name = ?");
            safe.setString(1, name);
            safe.executeQuery();
        } catch (SQLException e) {
            throw new IOException(e);
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String header = req.getHeader("X-Report");
        Runtime.getRuntime().exec("report " + header); // taint: http_header.shell
        new ProcessBuilder("report", header).start();
        new ProcessBuilder("sh", "-c", "report " + header).start(); // taint: http_header.shell
        try (ObjectInputStream in = new ObjectInputStream(req.getInputStream())) { // taint: http_body.deserialise
            in.readObject();
        } catch (ClassNotFoundException e) {
            throw new IOException(e);
        }
    }

    void files(HttpServletRequest req) throws IOException {
        String file = req.getParameter("file");
        Files.readAllBytes(Paths.get("/srv/reports", file)); // taint: http_param.path
        new FileInputStream(new File("/srv/reports", file)); // taint: http_param.path
        Path target = Path.of("/srv/reports").resolve(file);
        Files.delete(target); // taint: http_param.path
        int number = Integer.parseInt(req.getParameter("number"));
        Files.readString(Path.of("/srv/reports/" + number + ".txt"));
    }

    void remote(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        URL url = new URL(req.getParameter("url"));
        url.openStream(); // taint: http_param.http
        resp.sendRedirect(req.getParameter("next")); // taint: http_param.redirect
        resp.getWriter().println("<p>" + req.getParameter("q") + "</p>"); // taint: http_param.html
        resp.getWriter().println("<p>" + Encode.forHtml(req.getParameter("q")) + "</p>");
    }

    void sorted(HttpServletRequest req, Statement stmt) throws SQLException {
        String column = req.getParameter("sort");
        if (!COLUMNS.contains(column)) {
            throw new IllegalArgumentException("sort");
        }
        stmt.executeQuery("SELECT * FROM reports ORDER BY " + column);
        long page = Long.parseLong(req.getParameter("page"));
        stmt.executeQuery("SELECT * FROM reports LIMIT 10 OFFSET " + page * 10);
    }
}
