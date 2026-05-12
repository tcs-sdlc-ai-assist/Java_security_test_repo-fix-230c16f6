package com.example.vulnerabledemo.service;

import com.example.vulnerabledemo.dto.RegisterRequest;
import com.example.vulnerabledemo.dto.UserResponse;
import com.example.vulnerabledemo.model.User;
import com.example.vulnerabledemo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.NoSuchElementException;

/**
 * Business logic for user registration and retrieval.
 *
 * Security notes:
 * - Passwords are hashed with BCrypt (cost factor 12) before persistence.
 * - The raw password is discarded immediately after hashing.
 * - All queries go through Spring Data (parameterised); no raw SQL here.
 * - Returned data is always mapped to {@link UserResponse} — the password
 *   hash is never included in any outbound payload.
 */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UserService {

    private final UserRepository  userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Registers a new user.
     *
     * @throws IllegalArgumentException if the username or e-mail is already taken.
     */
    @Transactional
    public UserResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.username())) {
            throw new IllegalArgumentException("Username already taken.");
        }
        if (userRepository.existsByEmail(request.email())) {
            throw new IllegalArgumentException("Email already registered.");
        }

        User user = new User();
        user.setUsername(request.username());
        user.setEmail(request.email());
        // Hash with BCrypt; the raw password string is not retained
        user.setPasswordHash(passwordEncoder.encode(request.password()));

        return UserResponse.from(userRepository.save(user));
    }

    /** Returns a single user by ID, or throws if not found. */
    public UserResponse getById(Long id) {
        return userRepository.findById(id)
                .map(UserResponse::from)
                .orElseThrow(() -> new NoSuchElementException("User not found: " + id));
    }

    /** Returns all users (admin use-case). */
    public List<UserResponse> getAll() {
        return userRepository.findAll()
                .stream()
                .map(UserResponse::from)
                .toList();
    }

    /**
     * Enables or disables a user account.
     *
     * @throws NoSuchElementException if the user ID does not exist.
     */
    @Transactional
    public UserResponse setEnabled(Long id, boolean enabled) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new NoSuchElementException("User not found: " + id));
        user.setEnabled(enabled);
        return UserResponse.from(userRepository.save(user));
    }
}
