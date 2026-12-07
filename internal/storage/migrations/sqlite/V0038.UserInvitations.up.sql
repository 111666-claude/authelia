CREATE TABLE IF NOT EXISTS user_invitations (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    jti VARCHAR(36) NOT NULL,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    created_by VARCHAR(100) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    issued_ip VARCHAR(39) NOT NULL,
    accepted_at TIMESTAMP NULL DEFAULT NULL,
    accepted_ip VARCHAR(39) NULL DEFAULT NULL,
    revoked_at TIMESTAMP NULL DEFAULT NULL,
    revoked_ip VARCHAR(39) NULL DEFAULT NULL
);

CREATE UNIQUE INDEX user_invitations_jti_key ON user_invitations (jti);

CREATE INDEX user_invitations_username_key ON user_invitations (username);
