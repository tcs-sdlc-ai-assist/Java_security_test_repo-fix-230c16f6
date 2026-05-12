package com.example.vulnerabledemo.controller;

import com.example.vulnerabledemo.dto.RegisterRequest;
import com.example.vulnerabledemo.dto.UserResponse;
import com.example.vulnerabledemo.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Handles user registration and authentication.
 *
 * Security notes:
 *  - All inbound DTOs are annotated with {@code @Valid} to trigger Bean Validation
 *    before any service logic executes.
 *  - The response for registration never includes the password hash.
 *  - Login errors return a generic 401 regardless of whether the username or
 *    password was wrong — preventing user-enumeration attacks.
 *  - No sensitive data (tokens, hashes, internal IDs beyond the user's own) is
 *    logged at any level in this class.
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserService userService;
    private final com.example.vulnerabledemo.service.AuthService authService;

    /**
     * Registers a new user account.
     *
     * Returns 201 Created with the sanitised {@link UserResponse} on success,
     * or 409 Conflict if the username / e-mail is already taken (handled by
     * {@link com.example.vulnerabledemo.exception.GlobalExceptionHandler}).
     */
    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request) {
        UserResponse created = userService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    /**
     * Authenticates a user with username + password.
     *
     * Returns 200 OK on success, 401 Unauthorized on any failure.
     * The response body is intentionally generic to avoid leaking whether the
     * username exists in the system.
     */
    @PostMapping("/login")
    public ResponseEntity<String> login(
            @RequestParam String username,
            @RequestParam String password) {

        boolean authenticated = authService.authenticate(username, password);
        if (!authenticated) {
            // Generic message — do not distinguish "user not found" from "wrong password"
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body("Invalid credentials.");
        }
        // In a real application a signed JWT would be issued here and returned.
        return ResponseEntity.ok("Login successful.");
    }
}
