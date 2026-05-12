package com.example.vulnerabledemo.model;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;

/**
 * Lightweight session token transferred between client and server.
 *
 * This is the <em>only</em> class permitted by the {@code ObjectInputFilter}
 * whitelist in {@link com.example.vulnerabledemo.service.AuthService}.
 * All fields are primitives or JDK value types, so there are no gadget-chain
 * entry points within this class.
 */
public final class SessionToken implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String userId;
    private final String role;
    private final Instant issuedAt;
    private final Instant expiresAt;

    public SessionToken(String userId, String role, Instant issuedAt, Instant expiresAt) {
        this.userId    = Objects.requireNonNull(userId,    "userId must not be null");
        this.role      = Objects.requireNonNull(role,      "role must not be null");
        this.issuedAt  = Objects.requireNonNull(issuedAt,  "issuedAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    public String getUserId()    { return userId; }
    public String getRole()      { return role; }
    public Instant getIssuedAt() { return issuedAt; }
    public Instant getExpiresAt(){ return expiresAt; }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

    @Override
    public String toString() {
        // Intentionally omits sensitive fields from log output
        return "SessionToken{userId='" + userId + "', role='" + role +
               "', expiresAt=" + expiresAt + "}";
    }
}
