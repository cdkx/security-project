package ru.eremin.securityproject.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import ru.eremin.securityproject.model.User;

import java.time.LocalDateTime;
import java.util.Optional;


@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);

    Optional<User> findByEmail(String email);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);

    @Modifying
    @Query("UPDATE User u SET u.failedAttempts = :failedAttempts WHERE u.username = :username")
    void updateFailedAttempts(@Param("failedAttempts") int failedAttempts, @Param("username") String username);

    @Modifying
    @Query("UPDATE User u SET u.isAccountNonLocked = false, u.lockTime = :lockTime WHERE u.username = :username")
    void lockAccount(@Param("username") String username, @Param("lockTime") LocalDateTime lockTime);

    @Modifying
    @Query("UPDATE User u SET u.isAccountNonLocked = true, u.failedAttempts = 0, u.lockTime = NULL WHERE u.id = :id")
    void unlockAccount(@Param("id") Long id);

    @Query("SELECT CASE WHEN COUNT(u) > 0 THEN true ELSE false END FROM User u " +
           "WHERE u.username = :username AND u.isAccountNonLocked = false " +
           "AND u.lockTime > :current")
    boolean isAccountLocked(@Param("username") String username, @Param("current") LocalDateTime current);
}
