package ru.eremin.securityproject.exception;

import org.springframework.security.authentication.AccountStatusException;


public class AccountLockedException extends AccountStatusException {

    public AccountLockedException(String message) {
        super(message);
    }
}
