package com.siriusbank.api.web;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Standard customer login. The scenario's VIP customer authenticates here from
 * the web UI (baseline traffic).
 *
 * NOTE (weak-by-design): passwords are stored/compared in plaintext and the query
 * is intentionally simple. This lab is about the exploit chain and EDR
 * detection, not about being a hardened auth service.
 */
@RestController
public class LoginController {

    private final JdbcTemplate jdbc;

    @Autowired
    public LoginController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/api/login")
    public Map<String, Object> login(@RequestParam String username,
                                     @RequestParam String password) {
        Map<String, Object> resp = new HashMap<>();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT full_name, account_number, balance FROM customers WHERE username = ? AND password = ?",
                username, password);

        if (rows.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "Invalid credentials");
            return resp;
        }

        jdbc.update("INSERT INTO transactions (username, kind, amount, note) VALUES (?, 'login', 0, 'web login')",
                username);

        Map<String, Object> row = rows.get(0);
        resp.put("ok", true);
        resp.put("username", username);
        resp.put("fullName", row.get("full_name"));
        resp.put("accountNumber", row.get("account_number"));
        resp.put("balance", row.get("balance"));
        return resp;
    }
}
