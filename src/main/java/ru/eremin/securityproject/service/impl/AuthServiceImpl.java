package ru.eremin.securityproject.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import ru.eremin.securityproject.config.JWTUtils;
import ru.eremin.securityproject.dto.LoginRequest;
import ru.eremin.securityproject.dto.LoginResponse;
import ru.eremin.securityproject.dto.RegisterRequest;
import ru.eremin.securityproject.dto.UserDto;
import ru.eremin.securityproject.mapper.UserMapper;
import ru.eremin.securityproject.model.RefreshToken;
import ru.eremin.securityproject.model.Role;
import ru.eremin.securityproject.model.User;
import ru.eremin.securityproject.repository.RefreshTokenRepository;
import ru.eremin.securityproject.repository.UserRepository;
import ru.eremin.securityproject.service.AuthService;
import ru.eremin.securityproject.service.LoginAttemptService;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthServiceImpl implements AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JWTUtils jwtUtils;
    private final PasswordEncoder passwordEncoder;
    private final UserMapper userMapper;
    private final LoginAttemptService loginAttemptService;

    @Override
    public LoginResponse authenticate(LoginRequest request) {
        log.info("Authentication attempt for user: {}", request.username());

        User user = userRepository.findByUsername(request.username())
                .orElseThrow(() -> new BadCredentialsException("Invalid credentials"));

        if (loginAttemptService.isAccountLocked(request.username())) {
            log.warn("Attempt to login into locked account: {}", request.username());
            throw new LockedException("Account is locked. Please contact administrator.");
        }

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.username(),
                            request.password()
                    )
            );

            loginAttemptService.loginSucceeded(request.username());

            String accessToken = jwtUtils.generateToken(user);
            String refreshToken = createRefreshToken(user);

            log.info("Successful authentication for user: {}", request.username());

            return LoginResponse.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken)
                    .tokenType("Bearer")
                    .username(user.getUsername())
                    .role(user.getRole().name())
                    .build();

        } catch (BadCredentialsException ex) {
            loginAttemptService.loginFailed(request.username());
            log.warn("Failed authentication attempt for user: {}", request.username());
            throw ex;

        } catch (LockedException ex) {
            log.warn("Attempt to login into locked account: {}", request.username());
            throw ex;
        }
    }

    @Transactional
    protected String createRefreshToken(User user) {
        refreshTokenRepository.deleteByUser(user);

        HashMap<String, Object> claims = new HashMap<>();
        claims.put("type", "refresh");

        String refreshToken = jwtUtils.generateRefreshToken(claims, user);

        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .token(refreshToken)
                .user(user)
                .expiryDate(Instant.now().plusMillis(604800000L))
                .build();

        refreshTokenRepository.save(refreshTokenEntity);
        return refreshToken;
    }

    @Override
    @Transactional
    public LoginResponse refreshToken(String refreshToken) {
        log.info("Refreshing access token");

        RefreshToken storedToken = refreshTokenRepository.findByToken(refreshToken)
                .orElseThrow(() -> new IllegalArgumentException("Invalid refresh token"));

        if (storedToken.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(storedToken);
            throw new IllegalArgumentException("Refresh token expired");
        }

        User user = storedToken.getUser();
        String newAccessToken = jwtUtils.generateToken(user);
        String newRefreshToken = createRefreshToken(user);

        log.info("Token refreshed for user: {}", user.getUsername());

        return LoginResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken)
                .tokenType("Bearer")
                .username(user.getUsername())
                .role(user.getRole().name())
                .build();
    }

    @Override
    @Transactional
    public UserDto register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.username())) {
            throw new IllegalArgumentException("Username already exists");
        }
        if (userRepository.existsByEmail(request.email())) {
            throw new IllegalArgumentException("Email already exists");
        }

        Role role = Role.USER;
        if (request.role() != null && !request.role().isEmpty()) {
            try {
                role = Role.valueOf(request.role().toUpperCase());
            } catch (IllegalArgumentException ignored) {
            }
        }

        User user = User.builder()
                .username(request.username())
                .password(passwordEncoder.encode(request.password()))
                .email(request.email())
                .role(role)
                .isAccountNonLocked(true)
                .failedAttempts(0)
                .build();

        user = userRepository.save(user);
        log.info("New user registered: {} with role: {}", user.getUsername(), role);
        return userMapper.toDto(user);
    }

    @Override
    public void unlockAccount(Long userId) {
        loginAttemptService.unlockAccount(userId);
    }

    @Override
    public List<UserDto> getAllUsers() {
        return userMapper.toDtoList(userRepository.findAll());
    }
}
