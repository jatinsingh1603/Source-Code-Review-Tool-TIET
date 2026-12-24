package com.example.accounts;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import lombok.Data;

@RestController
public class FormController {
    JdbcTemplate jdbc;
    @Data static class F { private int n; private String s; private Integer m; }
    static class G { private int n; private String s; public int getN() { return n; } public String getS() { return s; } }
    record R(int n, String s) {}
    @PostMapping("/1") void a(@RequestBody F f) {
        jdbc.execute("x" + f.getN());
        jdbc.execute("x" + f.getM());
        jdbc.execute("x" + f.getS()); // taint: http_body.sql
    }
    @PostMapping("/2") void b(@RequestBody G f) {
        jdbc.execute("x" + f.getN());
        jdbc.execute("x" + f.getS()); // taint: http_body.sql
    }
    @PostMapping("/3") void c(@RequestBody R f) {
        jdbc.execute("x" + f.n());
        jdbc.execute("x" + f.s()); // taint: http_body.sql
    }
    @PostMapping("/4") void d(@RequestBody java.util.List<R> fs) {
        for (R f : fs) {
            jdbc.execute("x" + f.n());
            jdbc.execute("x" + f.s()); // taint: http_body.sql
        }
        fs.forEach(f -> jdbc.execute("x" + f.s())); // taint: http_body.sql
    }
}
