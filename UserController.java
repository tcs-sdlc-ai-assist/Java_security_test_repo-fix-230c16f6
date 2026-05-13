package com.example.vulnerabledemo.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/**
 * UserController — handles user lookup and file serving.
 *
 * ⚠️ SECURITY WARNING: This file is intentionally vulnerable for testing purposes.
 * Do NOT use any of the following patterns in production code.
 */
@RestController
@RequestMapping("/api/users")
public class UserController {

    private final JdbcTemplate jdbcTemplate;
    private static final String BASE_DIR = "/var/app/reports/";

    public UserController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * ⚠️ VULNERABILITY #1 — SQL Injection
     *
     * The user-supplied 'username' parameter is concatenated directly into the SQL
     * query string without sanitisation or parameterised binding.
     *
     * Exploit example:
     *   GET /api/users/search?username=admin' OR '1'='1
     *   GET /api/users/search?username='; DROP TABLE users; --
     *
     * Fix: use jdbcTemplate.query(sql, new Object[]{username}, ...) with a
     * parameterised placeholder instead of string concatenation.
     */
    @GetMapping("/search")
    public ResponseEntity<List<Map<String, Object>>> searchUsers(
            @RequestParam String username) {

        // ✅ Parameterized query — username is bound as a parameter, not interpolated
        if (username == null || username.length() > 64 || !username.matches("[a-zA-Z0-9_]+")) {
            return ResponseEntity.badRequest().build();
        }
        String sql = "SELECT id, username, email FROM users WHERE username = ?";
        List<Map<String, Object>> results = jdbcTemplate.queryForList(sql, username);
        return ResponseEntity.ok(results);
    }

    /**
     * ⚠️ VULNERABILITY #2 — Path Traversal (Directory Traversal)
     *
     * The 'filename' parameter is appended to BASE_DIR without normalisation or
     * validation. An attacker can supply sequences such as "../../etc/passwd" to
     * read arbitrary files on the server filesystem.
     *
     * Exploit example:
     *   GET /api/users/report?filename=../../etc/passwd
     *   GET /api/users/report?filename=../application.yaml
     *
     * Fix: resolve and normalise the path, then assert it still starts with BASE_DIR
     * before reading, e.g.:
     *   Path resolved = Paths.get(BASE_DIR).resolve(filename).normalize();
     *   if (!resolved.startsWith(BASE_DIR)) throw new SecurityException();
     */
    @GetMapping("/report")
    public ResponseEntity<String> getReport(@RequestParam String filename) {
        try {
            // ✅ Normalize and validate the resolved path stays within BASE_DIR
            Path basePath = Paths.get(BASE_DIR).toAbsolutePath().normalize();
            Path resolvedPath = basePath.resolve(filename).normalize().toAbsolutePath();
            if (!resolvedPath.startsWith(basePath)) {
                return ResponseEntity.status(400).body("Invalid filename.");
            }
            String content = new String(Files.readAllBytes(resolvedPath));
            return ResponseEntity.ok(content);
        } catch (IOException e) {
            return ResponseEntity.status(500).body("Error reading file.");
        }
    }
}