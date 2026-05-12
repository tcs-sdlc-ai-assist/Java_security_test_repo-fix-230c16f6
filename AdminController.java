package com.example.vulnerabledemo.controller;

import com.example.vulnerabledemo.dto.UserResponse;
import com.example.vulnerabledemo.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * Admin-only endpoints for user management.
 *
 * Security notes:
 *  - Every method is gated with {@code @PreAuthorize("hasRole('ADMIN')")} in
 *    addition to the URL-level restriction in {@link com.example.vulnerabledemo.config.SecurityConfig}.
 *    Defence-in-depth: removing one layer of security does not expose the endpoint.
 *  - Responses use the {@link UserResponse} DTO — password hashes are never returned.
 *  - Destructive operations (enable/disable) require the ADMIN role explicitly.
 */
@RestController
@RequestMapping("/api/admin/users")
@RequiredArgsConstructor
@PreAuthorize("hasRole('ADMIN')")   // class-level; all methods inherit this check
public class AdminController {

    private final UserService userService;

    /** Returns all registered users. */
    @GetMapping
    public ResponseEntity<List<UserResponse>> listAllUsers() {
        return ResponseEntity.ok(userService.getAll());
    }

    /** Returns a single user by ID. */
    @GetMapping("/{id}")
    public ResponseEntity<UserResponse> getUser(@PathVariable Long id) {
        return ResponseEntity.ok(userService.getById(id));
    }

    /** Disables the specified user account. */
    @PutMapping("/{id}/disable")
    public ResponseEntity<UserResponse> disableUser(@PathVariable Long id) {
        return ResponseEntity.ok(userService.setEnabled(id, false));
    }

    /** Re-enables the specified user account. */
    @PutMapping("/{id}/enable")
    public ResponseEntity<UserResponse> enableUser(@PathVariable Long id) {
        return ResponseEntity.ok(userService.setEnabled(id, true));
    }
}
