package com.example.vulnerabledemo.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Simple in-memory sliding-window rate limiter applied to authentication endpoints.
 *
 * Protects against:
 *  - Credential brute-force attacks on /api/auth/login
 *  - Automated registration abuse on /api/auth/register
 *
 * Design notes:
 *  - Keys on client IP address (X-Forwarded-For header is intentionally NOT used
 *    to prevent IP spoofing; the real remote address is used instead).
 *  - Allows MAX_REQUESTS per IP within WINDOW_SECONDS. Exceeding the limit
 *    returns 429 Too Many Requests.
 *  - For production use, replace this with a distributed rate limiter (e.g. Redis
 *    + Bucket4j) so limits are shared across multiple application instances.
 */
@Component
public class RateLimiterFilter extends OncePerRequestFilter {

    private static final int MAX_REQUESTS    = 10;
    private static final int WINDOW_SECONDS  = 60;

    private static final String[] PROTECTED_PATHS = {
        "/api/auth/login",
        "/api/auth/register"
    };

    // ConcurrentHashMap for thread-safe access without external synchronisation
    private final Map<String, WindowEntry> requestCounts = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String path = request.getRequestURI();
        if (!isProtected(path)) {
            filterChain.doFilter(request, response);
            return;
        }

        // Use the real remote address — never a spoofable header
        String clientIp = request.getRemoteAddr();
        long now = Instant.now().getEpochSecond();

        WindowEntry entry = requestCounts.compute(clientIp, (ip, existing) -> {
            if (existing == null || (now - existing.windowStart) > WINDOW_SECONDS) {
                return new WindowEntry(now, new AtomicInteger(1));
            }
            existing.count.incrementAndGet();
            return existing;
        });

        if (entry.count.get() > MAX_REQUESTS) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType("application/json");
            response.getWriter().write(
                "{\"error\":\"Too many requests. Please try again later.\"}");
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean isProtected(String path) {
        for (String p : PROTECTED_PATHS) {
            if (path.equals(p)) return true;
        }
        return false;
    }

    private record WindowEntry(long windowStart, AtomicInteger count) {}
}
