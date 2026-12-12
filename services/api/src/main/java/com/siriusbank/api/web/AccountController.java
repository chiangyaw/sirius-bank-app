package com.siriusbank.api.web;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Account balance + money movement. The /transfer endpoint is what the attacker
 * abuses to drain the VIP's account once inside (MITRE T1565.001 — data manipulation).
 */
@RestController
public class AccountController {

    private final JdbcTemplate jdbc;

    @Autowired
    public AccountController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/api/balance")
    public Map<String, Object> balance(@RequestParam String username) {
        Map<String, Object> resp = new HashMap<>();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT full_name, account_number, balance FROM customers WHERE username = ?", username);
        if (rows.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "No such account");
            return resp;
        }
        Map<String, Object> row = rows.get(0);
        resp.put("ok", true);
        resp.put("username", username);
        resp.put("fullName", row.get("full_name"));
        resp.put("accountNumber", row.get("account_number"));
        resp.put("balance", row.get("balance"));
        return resp;
    }

    /**
     * Withdraw / transfer funds out of an account. No authorization check on purpose:
     * whoever can reach this endpoint can move money — the attacker uses it (or a
     * direct DB UPDATE) to zero out the VIP's balance.
     */
    @PostMapping("/api/transfer")
    public Map<String, Object> transfer(@RequestParam String username,
                                        @RequestParam BigDecimal amount,
                                        @RequestParam(required = false, defaultValue = "external") String to) {
        Map<String, Object> resp = new HashMap<>();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT balance FROM customers WHERE username = ?", username);
        if (rows.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "No such account");
            return resp;
        }
        BigDecimal balance = (BigDecimal) rows.get(0).get("balance");
        if (balance.compareTo(amount) < 0) {
            resp.put("ok", false);
            resp.put("error", "Insufficient funds");
            return resp;
        }
        jdbc.update("UPDATE customers SET balance = balance - ? WHERE username = ?", amount, username);
        jdbc.update("INSERT INTO transactions (username, kind, amount, note) VALUES (?, 'transfer', ?, ?)",
                username, amount, "transfer to " + to);

        BigDecimal newBalance = jdbc.queryForObject(
                "SELECT balance FROM customers WHERE username = ?", BigDecimal.class, username);
        resp.put("ok", true);
        resp.put("username", username);
        resp.put("transferred", amount);
        resp.put("balance", newBalance);
        return resp;
    }
}
