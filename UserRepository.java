package com.example.vulnerabledemo.repository;

import com.example.vulnerabledemo.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * Spring Data repository for {@link User} entities.
 *
 * All query methods use Spring Data's derived-query mechanism or JPQL with
 * named parameters — no raw string concatenation, no native SQL with user
 * input. This guarantees parameterised queries at the ORM level.
 */
@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);

    Optional<User> findByEmail(String email);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);
}
