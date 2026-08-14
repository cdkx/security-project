package ru.eremin.securityproject.service.impl;

import lombok.AllArgsConstructor;
import org.springframework.stereotype.Service;
import ru.eremin.securityproject.dto.UserDto;
import ru.eremin.securityproject.mapper.UserMapper;
import ru.eremin.securityproject.model.User;
import ru.eremin.securityproject.repository.UserRepository;
import ru.eremin.securityproject.service.UserService;


@Service
@AllArgsConstructor
public class UserServiceImpl implements UserService {
    private final UserRepository userRepository;
    private final UserMapper userMapper;

    @Override
    public UserDto getCurrentUser(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
        return userMapper.toDto(user);
    }
}
