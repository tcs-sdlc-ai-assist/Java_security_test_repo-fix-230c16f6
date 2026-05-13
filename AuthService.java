package com.example.vulnerabledemo.service;

import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Base64;

/**
 * AuthService — handles authentication and session token processing.
 *
 * ⚠️ SECURITY WARNING: This file is intentionally vulnerable for testing purposes.
 * Do NOT use any of the following patterns in production code.
 */
@Service
public class AuthService {

    /**
     * ⚠️ VULNERABILITY #1 — Hardcoded Credentials
     *
     * The admin username and password are baked directly into source code.
     * Anyone with read access to the repository (or a decompiled JAR) immediately
     * gains valid credentials. Rotating the password requires a full redeploy.
     *
     * Exploit: read the source or the compiled .class / JAR and extract the literals.
     *
     * Fix: load credentials from environment variables or a secrets manager at
     * runtime — never commit them to version control.
     *   String adminUser = System.getenv("ADMIN_USERNAME");
     *   String adminPass = System.getenv("ADMIN_PASSWORD");
     */
    // ❌ Hardcoded admin credentials embedded in source
    private static final String ADMIN_USERNAME = "superadmin";
    private static final String ADMIN_PASSWORD = "Admin@1234!";

    /**
     * Maximum allowed length (in bytes) for a decoded session token payload.
     * Prevents resource exhaustion via oversized inputs.
     */
    private static final int MAX_TOKEN_BYTES = 4096;

    /**
     * Strict ObjectInputFilter whitelist: only com.example.SessionToken is permitted;
     * all other classes are rejected by default.
     */
    private static final ObjectInputFilter SESSION_TOKEN_FILTER =
            ObjectInputFilter.Config.createFilter("com.example.SessionToken;!*");

    /**
     * Authenticates a user against the hardcoded admin account.
     * All other users are rejected (no real user store is consulted).
     */
    public boolean authenticate(String username, String password) {
        // Simple constant-time-unsafe string comparison on top of hardcoded secrets
        return ADMIN_USERNAME.equals(username) && ADMIN_PASSWORD.equals(password);
    }

    /**
     * ⚠️ VULNERABILITY #2 — Insecure Deserialization (CWE-502)
     *
     * The method accepts a Base64-encoded string from the caller, decodes it, and
     * passes the raw bytes straight to ObjectInputStream without any class filtering
     * or validation. An attacker can craft a malicious serialised payload (e.g. using
     * ysoserial with a Commons-Collections gadget chain) that executes arbitrary code
     * on the server the moment readObject() is called.
     *
     * Exploit example (ysoserial):
     *   java -jar ysoserial.jar CommonsCollections1 "calc.exe" | base64 -w0
     *   POST /api/auth/session  { "token": "<base64 payload>" }
     *
     * Fix: never deserialise untrusted data. If serialisation is required, use a safe
     * format (JSON with a strict schema), or at minimum apply a whitelist-based
     * ObjectInputFilter:
     *   ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("com.example.**;!*");
     *   ois.setObjectInputFilter(filter);
     */
    public Object processSessionToken(String base64Token) {
        try {
            // Input length validation to prevent resource exhaustion
            if (base64Token == null || base64Token.length() > (MAX_TOKEN_BYTES * 2)) {
                throw new IllegalArgumentException("Session token exceeds maximum allowed length");
            }

            byte[] data = Base64.getDecoder().decode(base64Token);

            // Additional check on decoded byte length
            if (data.length > MAX_TOKEN_BYTES) {
                throw new IllegalArgumentException("Decoded session token exceeds maximum allowed size");
            }

            // Apply strict whitelist ObjectInputFilter before calling readObject()
            // to prevent arbitrary class deserialization and gadget-chain attacks.
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                ois.setObjectInputFilter(SESSION_TOKEN_FILTER);
                return ois.readObject();
            }
        } catch (IOException | ClassNotFoundException e) {
            throw new RuntimeException("Failed to process session token", e);
        }
    }
}