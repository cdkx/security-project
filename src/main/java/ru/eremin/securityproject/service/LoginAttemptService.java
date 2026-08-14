package ru.eremin.securityproject.service;


public interface LoginAttemptService {

    void loginFailed(String username);

    void loginSucceeded(String username);

    boolean isAccountLocked(String username);

    void unlockAccount(Long userId);
}
