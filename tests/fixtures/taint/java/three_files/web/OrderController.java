package com.example.web;

import com.example.service.OrderService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class OrderController {
    private final OrderService orders;

    public OrderController(OrderService orders) {
        this.orders = orders;
    }

    @GetMapping("/orders")
    public Object find(@RequestParam String customer, @RequestParam String city) {
        orders.count(city);
        return orders.find(customer);
    }
}
