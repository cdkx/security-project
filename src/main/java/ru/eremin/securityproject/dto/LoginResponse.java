package ru.eremin.securityproject.dto;

import lombok.Builder;


@Builder
public record LoginResponse(
        String accessToken,
        String refreshToken,
        String tokenType,
        String username,
        String role
) {
}
