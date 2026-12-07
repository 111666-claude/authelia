CREATE TABLE IF NOT EXISTS user_group_memberships (
    id INTEGER NOT NULL PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(100) COLLATE utf8mb4_bin NOT NULL,
    group_name VARCHAR(100) COLLATE utf8mb4_bin NOT NULL,
    expires_at TIMESTAMP NULL DEFAULT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE UNIQUE INDEX user_group_memberships_user_group_key ON user_group_memberships (username, group_name);

CREATE INDEX user_group_memberships_expires_at ON user_group_memberships (expires_at);
