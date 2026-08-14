package ru.eremin.securityproject.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import ru.eremin.securityproject.model.User;
import ru.eremin.securityproject.repository.UserRepository;
import ru.eremin.securityproject.service.LoginAttemptService;

import java.time.LocalDateTime;


@Service
@RequiredArgsConstructor
@Slf4j
public class LoginAttemptServiceImpl implements LoginAttemptService {
    private final UserRepository userRepository;

    @Value("${security.max-failed-attempts:5}")
    private int maxFailedAttempts;

    @Value("${security.lock-duration-minutes:30}")
    private int lockDurationMinutes;

    /**
     * Обработка неудачной попытки входа.
     * REQUIRES_NEW — коммитится независимо от внешней транзакции.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Override
    public void loginFailed(String username) {
        User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) return;

        int attempts = user.getFailedAttempts() + 1;
        user.setFailedAttempts(attempts);

        log.warn("Failed login attempt #{} for user: {}", attempts, username);

        if (attempts >= maxFailedAttempts) {
            user.setAccountNonLocked(false);
            user.setLockTime(LocalDateTime.now());
            log.warn("Account LOCKED after {} failed attempts: {}", attempts, username);
        }

        userRepository.save(user);
    }

    /**
     * Сброс счётчика при успешном входе.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Override
    public void loginSucceeded(String username) {
        User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) return;

        if (user.getFailedAttempts() > 0) {
            user.setFailedAttempts(0);
            userRepository.save(user);
            log.debug("Reset failed attempts for user: {}", username);
        }
    }

    /**
     * Проверка и автоматическая разблокировка.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Override
    public boolean isAccountLocked(String username) {
        User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) return false;

        if (!user.isAccountNonLocked()) {
            // Проверяем не истёк ли срок блокировки
            if (user.getLockTime() != null &&
                    user.getLockTime().plusMinutes(lockDurationMinutes).isBefore(LocalDateTime.now())) {
                // Автоматическая разблокировка
                user.setAccountNonLocked(true);
                user.setFailedAttempts(0);
                user.setLockTime(null);
                userRepository.save(user);
                log.info("Account auto-unlocked after lock duration: {}", username);
                return false;
            }
            return true;
        }
        return false;
    }

    /**
     * Разблокировка администратором.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Override
    public void unlockAccount(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        user.setAccountNonLocked(true);
        user.setFailedAttempts(0);
        user.setLockTime(null);
        userRepository.save(user);
        log.info("Account unlocked by admin: {}", user.getUsername());
    }
}
