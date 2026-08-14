package ru.eremin.securityproject.controller;

import lombok.AllArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ru.eremin.securityproject.dto.UserDto;
import ru.eremin.securityproject.service.AuthService;

import java.util.List;


@RestController
@RequestMapping("/api/v1/admin")
@PreAuthorize("hasRole('SUPER_ADMIN')")
@AllArgsConstructor
public class AdminController {
    private final AuthService authService;

    /**
     * Получить всех пользователей
     */
    @GetMapping("/users")
    public ResponseEntity<List<UserDto>> getAllUsers() {
        return ResponseEntity.ok(authService.getAllUsers());
    }

    /**
     * Разблокировать аккаунт
     */
    @PostMapping("/users/{id}/unlock")
    public ResponseEntity<String> unlockUser(@PathVariable Long id) {
        authService.unlockAccount(id);
        return ResponseEntity.ok("Account unlocked successfully");
    }

    /**
     * Управление пользователями
     */
    @DeleteMapping("/users/{id}")
    public ResponseEntity<String> deleteUser(@PathVariable Long id) {
        return ResponseEntity.ok("User " + id + " deleted (simulated)");
    }

    /**
     * Системная статистика
     */
    @GetMapping("/system/stats")
    public ResponseEntity<String> getSystemStats() {
        return ResponseEntity.ok("SUPER_ADMIN: system statistics and management panel");
    }
}
