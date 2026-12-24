package com.example.store;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;

class JdbcOrderStore implements OrderStore {
    private JdbcTemplate jdbc;

    @Override
    public List<String> select(String filter) {
        return jdbc.queryForList("SELECT id FROM orders WHERE " + filter, String.class); // taint: http_param.sql
    }

    @Override
    public int count(String city) {
        return jdbc.queryForObject("SELECT count(*) FROM orders WHERE city = ?", Integer.class, city);
    }
}
