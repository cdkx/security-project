package ru.eremin.securityproject.service;

import ru.eremin.securityproject.dto.LoginRequest;
import ru.eremin.securityproject.dto.LoginResponse;
import ru.eremin.securityproject.dto.RegisterRequest;
import ru.eremin.securityproject.dto.UserDto;

import java.util.List;


public interface AuthService {

    LoginResponse authenticate(LoginRequest request);

    LoginResponse refreshToken(String refreshToken);

    UserDto register(RegisterRequest request);

    void unlockAccount(Long userId);

    List<UserDto> getAllUsers();
}
