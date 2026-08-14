package ru.eremin.securityproject.service;

import ru.eremin.securityproject.dto.UserDto;


public interface UserService {

    UserDto getCurrentUser(String username);
}
