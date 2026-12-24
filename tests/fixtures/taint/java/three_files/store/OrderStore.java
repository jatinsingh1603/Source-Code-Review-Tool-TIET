package com.example.store;

import java.util.List;

public interface OrderStore {
    List<String> select(String filter);

    int count(String city);
}
