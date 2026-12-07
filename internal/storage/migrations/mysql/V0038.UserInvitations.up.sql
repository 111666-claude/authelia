CREATE TABLE IF NOT EXISTS user_invitations (
    id INTEGER NOT NULL PRIMARY KEY AUTO_INCREMENT,
    jti CHAR(36) NOT NULL,
    username VARCHAR(100) COLLATE utf8mb4_bin NOT NULL,
    email VARCHAR(255) NOT NULL,
    created_by VARCHAR(100) COLLATE utf8mb4_bin NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    issued_ip VARCHAR(39) NOT NULL,
    accepted_at TIMESTAMP NULL DEFAULT NULL,
    accepted_ip VARCHAR(39) NULL DEFAULT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,
    revoked_ip VARCHAR(39) NULL DEFAULT NULL,
    UNIQUE KEY user_invitations_jti_key (jti),
    KEY user_invitations_username_key (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;
