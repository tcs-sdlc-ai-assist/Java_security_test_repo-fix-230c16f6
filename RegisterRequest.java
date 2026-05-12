package com.example.vulnerabledemo.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Inbound DTO for new user registration.
 *
 * Bean Validation annotations enforce constraints before any service logic runs,
 * reducing the attack surface for malformed input.
 */
public record RegisterRequest(

        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 50, message = "Username must be 3–50 characters")
        @Pattern(
            regexp  = "^[a-zA-Z0-9_.-]+$",
            message = "Username may only contain letters, digits, underscores, hyphens, and dots"
        )
        String username,

        @NotBlank(message = "Email is required")
        @Email(message = "Must be a valid e-mail address")
        @Size(max = 120)
        String email,

        /**
         * Password policy: minimum 8 characters, at least one uppercase letter,
         * one lowercase letter, one digit, and one special character.
         * The raw value is used only to produce a BCrypt hash; it is never
         * stored, logged, or returned in any response.
         */
        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 100, message = "Password must be 8–100 characters")
        @Pattern(
            regexp  = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^a-zA-Z0-9]).+$",
            message = "Password must contain uppercase, lowercase, digit, and special character"
        )
        String password
) {}
