package com.example.vulnerabledemo.dto;

import jakarta.validation.constraints.*;

import java.math.BigDecimal;

/**
 * Inbound DTO for initiating a payment.
 *
 * Strict validation annotations ensure only well-formed requests reach the
 * service layer. Currency is validated against a fixed three-letter pattern
 * rather than being passed raw to the payment gateway.
 */
public record PaymentRequest(

        @NotNull(message = "Amount is required")
        @DecimalMin(value = "0.01", message = "Amount must be at least 0.01")
        @DecimalMax(value = "999999.99", message = "Amount exceeds maximum allowed")
        @Digits(integer = 6, fraction = 2, message = "Invalid amount format")
        BigDecimal amount,

        @NotBlank(message = "Currency is required")
        @Pattern(
            regexp  = "^[A-Z]{3}$",
            message = "Currency must be a 3-letter ISO 4217 code (e.g. USD, EUR, INR)"
        )
        String currency,

        /**
         * Provider payment method token (e.g. Stripe PaymentMethod ID "pm_...").
         * This is an opaque reference issued by the client-side SDK — raw card
         * details must NEVER be sent to this endpoint.
         */
        @NotBlank(message = "Payment method token is required")
        @Size(max = 200)
        String paymentMethodToken
) {}
