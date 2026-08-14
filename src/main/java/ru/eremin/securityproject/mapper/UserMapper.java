package ru.eremin.securityproject.mapper;

import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import ru.eremin.securityproject.dto.UserDto;
import ru.eremin.securityproject.model.User;

import java.util.List;

import static org.mapstruct.MappingConstants.ComponentModel.SPRING;


@Mapper(componentModel = SPRING)
public interface UserMapper {

    @Mapping(source = "accountNonLocked", target = "accountNonLocked")
    @Mapping(source = "role", target = "role")
    UserDto toDto(User user);

    List<UserDto> toDtoList(List<User> users);
}
