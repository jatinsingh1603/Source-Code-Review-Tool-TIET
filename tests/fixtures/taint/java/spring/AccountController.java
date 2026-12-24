package com.example.accounts;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
@RequestMapping("/accounts")
public class AccountController {
    private final JdbcTemplate jdbc;
    private final RestTemplate rest;

    public AccountController(JdbcTemplate jdbc, RestTemplate rest) {
        this.jdbc = jdbc;
        this.rest = rest;
    }

    @GetMapping("/{name}")
    public List<Map<String, Object>> byName(@PathVariable String name) {
        return jdbc.queryForList("SELECT * FROM accounts WHERE name = '" + name + "'"); // taint: http_param.sql
    }

    @GetMapping("/id/{id}")
    public Map<String, Object> byId(@PathVariable Long id, Model model) {
        return jdbc.queryForMap("SELECT * FROM accounts WHERE id = " + id);
    }

    @GetMapping("/safe")
    public List<Map<String, Object>> bound(@RequestParam("name") String name) {
        return jdbc.queryForList("SELECT * FROM accounts WHERE name = ?", name);
    }

    @PostMapping
    public void create(@RequestBody AccountForm form) {
        jdbc.update("INSERT INTO accounts (name) VALUES ('" + form.getName() + "')"); // taint: http_body.sql
        jdbc.update("INSERT INTO audit (account) VALUES (" + form.getOwner() + ")");
    }

    @GetMapping("/search")
    public String search(String q, @RequestHeader("X-Callback") String callback) {
        StringBuilder sql = new StringBuilder("SELECT name FROM accounts WHERE name LIKE '%");
        sql.append(q).append("%'");
        jdbc.queryForObject(sql.toString(), String.class); // taint: http_param.sql
        return rest.getForObject(callback, String.class); // taint: http_header.http
    }

    private String describe(String text) {
        return jdbc.queryForObject("SELECT '" + text + "'", String.class);
    }
}
