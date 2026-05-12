package com.example.vulnerabledemo.service;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Thin wrapper around Spring Security's {@link BCryptPasswordEncoder}.
 *
 * BCrypt is used because it is:
 *  - Adaptive (cost factor can be increased as hardware improves).
 *  - Salted automatically (each hash includes a unique random salt).
 *  - Resistant to GPU-based brute-force attacks due to its memory-hard design.
 *
 * Cost factor 12 is chosen as a balance between security and response-time
 * acceptable for an interactive login (≈ 250–400 ms on modern hardware).
 * Increase to 13 or 14 as compute capacity grows.
 *
 * MD5, SHA-1, and unsalted SHA-256 are explicitly NOT used here.
 */
@Service
public class PasswordEncoderService {

    private static final int BCRYPT_COST = 12;

    private final PasswordEncoder encoder = new BCryptPasswordEncoder(BCRYPT_COST);

    /**
     * Returns a BCrypt hash of the given raw password.
     * The raw value should be discarded by the caller immediately after this call.
     */
    public String encode(CharSequence rawPassword) {
        return encoder.encode(rawPassword);
    }

    /**
     * Validates a raw password against a stored BCrypt hash in constant time.
     * Returns {@code true} only when they match.
     */
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        return encoder.matches(rawPassword, encodedPassword);
    }

    /**
     * Exposes the underlying {@link PasswordEncoder} bean for injection into
     * Spring Security's authentication infrastructure.
     */
    public PasswordEncoder asBean() {
        return encoder;
    }
}
