package com.example.accounts;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class Label {
    private String name;

    public String getName() {
        return "fixed";
    }
}
