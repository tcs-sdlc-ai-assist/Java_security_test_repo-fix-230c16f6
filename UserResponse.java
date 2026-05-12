package com.example.vulnerabledemo.dto;

import com.example.vulnerabledemo.model.User;

import java.time.Instant;

/**
 * Outbound DTO for user data returned in API responses.
 *
 * Critically, this record does NOT include {@code passwordHash} or any other
 * internal field that must not be exposed to clients. Mapping to this DTO at
 * the service layer is the last line of defence against accidental data leakage
 * if serialisation configuration changes in the future.
 */
public record UserResponse(
        Long    id,
        String  username,
        String  email,
        String  role,
        Instant createdAt
) {
    /** Convenience factory — converts a {@link User} entity to this DTO. */
    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole().name(),
                user.getCreatedAt()
        );
    }
}
