package com.example.service;

import com.example.store.*;
import java.util.List;

public class OrderService {
    private OrderStore store;

    public List<String> find(String customer) {
        String filter = "customer = '" + customer.trim() + "'";
        return store.select(filter);
    }

    public int count(String city) {
        return store.count(city);
    }
}
