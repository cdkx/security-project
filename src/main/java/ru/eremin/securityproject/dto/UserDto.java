package ru.eremin.securityproject.dto;

import lombok.Builder;

import java.time.LocalDateTime;


@Builder
public record UserDto(
        Long id,
        String username,
        String email,
        String role,
        boolean accountNonLocked,
        int failedAttempts,
        LocalDateTime createdAt
) {
}
