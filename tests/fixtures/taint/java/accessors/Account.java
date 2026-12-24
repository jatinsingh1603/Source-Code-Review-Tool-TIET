package com.example.accounts;

import lombok.Data;

@Data
public class Account {
    private String name;
    private long id;
    private boolean isOpen;
}
