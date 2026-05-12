package com.example.vulnerabledemo.controller;

import com.example.vulnerabledemo.dto.PaymentRequest;
import com.example.vulnerabledemo.model.Payment;
import com.example.vulnerabledemo.service.PaymentService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;

/**
 * REST controller for payment operations.
 *
 * Security notes:
 *  - {@code @PreAuthorize} ensures the caller can only access their own payments.
 *    The authenticated principal's ID is sourced from the security context —
 *    not from a user-supplied request parameter — preventing IDOR attacks.
 *  - {@code @Valid} triggers Bean Validation on the request body before any
 *    service logic runs.
 *  - Provider API keys are never present in this class; they are injected into
 *    the service layer from environment variables.
 */
@RestController
@RequestMapping("/api/payments")
@RequiredArgsConstructor
public class PaymentController {

    private final PaymentService paymentService;

    /**
     * Creates a new payment for the authenticated user.
     *
     * The user ID is obtained from the security context, not from the request body,
     * preventing a user from submitting payments on behalf of another account.
     */
    @PostMapping
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<Payment> createPayment(
            @Valid @RequestBody PaymentRequest request,
            @RequestAttribute("authenticatedUserId") Long userId) {

        Payment payment = paymentService.createPayment(userId, request);
        return ResponseEntity.status(HttpStatus.CREATED).body(payment);
    }

    /**
     * Returns all payments for the currently authenticated user.
     */
    @GetMapping("/my")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<Payment>> getMyPayments(
            @RequestAttribute("authenticatedUserId") Long userId) {

        return ResponseEntity.ok(paymentService.getPaymentsForUser(userId));
    }

    /**
     * Returns payments for the authenticated user within a date range.
     *
     * Date parameters are parsed as ISO-8601 instants by Spring's type conversion;
     * they are never interpolated into query strings.
     */
    @GetMapping("/my/range")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<Payment>> getMyPaymentsInRange(
            @RequestAttribute("authenticatedUserId") Long userId,
            @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to) {

        return ResponseEntity.ok(paymentService.getPaymentsInRange(userId, from, to));
    }
}
