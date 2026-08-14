package ru.eremin.securityproject.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;


@RestController
@RequestMapping("/api/v1/moderator")
@PreAuthorize("hasRole('MODERATOR')")
public class ModeratorController {

    /**
     * Просмотр контента на модерации
     */
    @GetMapping("/content")
    public ResponseEntity<String> viewContent() {
        return ResponseEntity.ok("Moderator: viewing content pending moderation");
    }

    /**
     * Одобрение/отклонение контента
     */
    @PostMapping("/content/{id}/approve")
    public ResponseEntity<String> approveContent(@PathVariable Long id) {
        return ResponseEntity.ok("Moderator: content " + id + " approved");
    }

    @PostMapping("/content/{id}/reject")
    public ResponseEntity<String> rejectContent(@PathVariable Long id) {
        return ResponseEntity.ok("Moderator: content " + id + " rejected");
    }

    /**
     * Просмотр статистики модерации
     */
    @GetMapping("/stats")
    public ResponseEntity<String> getModerationStats() {
        return ResponseEntity.ok("Moderator: moderation statistics");
    }
}
