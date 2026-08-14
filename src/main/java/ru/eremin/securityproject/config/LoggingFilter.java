package ru.eremin.securityproject.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;


@Slf4j
@Component
@RequiredArgsConstructor
public class LoggingFilter extends OncePerRequestFilter {
    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        long startTime = System.currentTimeMillis();
        String requestURI = request.getRequestURI();
        String method = request.getMethod();
        String remoteAddr = request.getRemoteAddr();
        String userAgent = request.getHeader("User-Agent");

        // Логируем только аутентификационные и важные эндпоинты
        if (isAuthEndpoint(requestURI)) {
            log.info("[{}] {} {} from IP: {} | UA: {}",
                    LocalDateTime.now().format(FORMATTER),
                    method,
                    requestURI,
                    remoteAddr,
                    userAgent != null ? userAgent.substring(0, Math.min(userAgent.length(), 50)) : "Unknown");
        }

        filterChain.doFilter(request, response);

        long duration = System.currentTimeMillis() - startTime;
        int status = response.getStatus();

        if (isAuthEndpoint(requestURI)) {
            String level = (status >= 200 && status < 400) ? "SUCCESS" : "FAILED";
            log.info("[{}] {} {} {} - Status: {} - Duration: {}ms",
                    LocalDateTime.now().format(FORMATTER),
                    level,
                    method,
                    requestURI,
                    status,
                    duration);
        }
    }

    private boolean isAuthEndpoint(String uri) {
        return uri.contains("/auth/") ||
                uri.contains("/login") ||
                uri.contains("/admin/") ||
                uri.contains("/moderator/");
    }
}
