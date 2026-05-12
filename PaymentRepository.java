package com.example.vulnerabledemo.repository;

import com.example.vulnerabledemo.model.Payment;
import com.example.vulnerabledemo.model.Payment.PaymentStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Spring Data repository for {@link Payment} entities.
 *
 * JPQL named parameters (:param) are used throughout — user-supplied values
 * are never interpolated into query strings.
 */
@Repository
public interface PaymentRepository extends JpaRepository<Payment, Long> {

    List<Payment> findByUserId(Long userId);

    Optional<Payment> findByProviderChargeId(String providerChargeId);

    List<Payment> findByStatus(PaymentStatus status);

    /**
     * Returns all payments for a user that fall within a given time window.
     * Both bounds are passed as bind parameters to prevent injection.
     */
    @Query("""
           SELECT p FROM Payment p
            WHERE p.user.id = :userId
              AND p.createdAt BETWEEN :from AND :to
           ORDER BY p.createdAt DESC
           """)
    List<Payment> findByUserIdAndDateRange(
            @Param("userId") Long userId,
            @Param("from")   Instant from,
            @Param("to")     Instant to);
}
