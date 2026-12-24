package com.example.accounts;

import jakarta.validation.Valid;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.reactive.function.client.WebClient;

public class ProfileController {
    enum Order { NAME, CREATED }

    private JdbcTemplate jdbc;
    private WebClient client;

    @GetMapping("/me")
    public Object me(@AuthenticationPrincipal String user, Order order) {
        return jdbc.queryForList("SELECT * FROM users WHERE name = '" + user + "' ORDER BY " + order);
    }

    @PostMapping("/me")
    public void rename(@Valid AccountForm form) {
        jdbc.update("UPDATE users SET name = '" + form.getName() + "'"); // taint: http_param.sql
    }

    @GetMapping("/invoice/{number}")
    public String invoice(@PathVariable long number) throws IOException {
        return Files.readString(Path.of("/srv/invoices/" + number + ".txt"));
    }

    @GetMapping("/preview")
    public Object preview(@RequestParam String url) {
        return client.get().uri(url).retrieve(); // taint: http_param.http
    }

    @PostMapping("/avatar")
    public void avatar(MultipartFile file) throws IOException {
        file.transferTo(new java.io.File("/srv/avatars", file.getOriginalFilename())); // taint: http_upload.path
    }
}
