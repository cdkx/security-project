package ru.eremin.securityproject.controller;

import lombok.AllArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ru.eremin.securityproject.dto.UserDto;
import ru.eremin.securityproject.service.UserService;


@RestController
@RequestMapping("/api/v1/user")
@AllArgsConstructor
public class UserController {
    private final UserService userService;

    /**
     * Получение профиля текущего пользователя
     * Доступно всем аутентифицированным пользователям
     */
    @GetMapping("/profile")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserDto> getProfile(@AuthenticationPrincipal UserDetails userDetails) {
        UserDto profile = userService.getCurrentUser(userDetails.getUsername());
        return ResponseEntity.ok(profile);
    }

    /**
     * Получение списка всех пользователей (только USER и выше)
     */
    @GetMapping("/list")
    @PreAuthorize("hasAnyRole('USER', 'MODERATOR', 'SUPER_ADMIN')")
    public ResponseEntity<String> getUserList() {
        return ResponseEntity.ok("List of users (accessible by USER, MODERATOR, SUPER_ADMIN)");
    }
}
