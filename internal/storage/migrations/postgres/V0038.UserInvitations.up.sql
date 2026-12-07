CREATE TABLE IF NOT EXISTS user_invitations (
    id SERIAL CONSTRAINT user_invitations_pkey PRIMARY KEY,
    jti CHAR(36) NOT NULL,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    created_by VARCHAR(100) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    issued_ip VARCHAR(39) NOT NULL,
    accepted_at TIMESTAMP WITH TIME ZONE NULL DEFAULT NULL,
    accepted_ip VARCHAR(39) NULL DEFAULT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE NULL DEFAULT NULL,
    revoked_ip VARCHAR(39) NULL DEFAULT NULL
);

CREATE UNIQUE INDEX user_invitations_jti_key ON user_invitations (jti);

CREATE INDEX user_invitations_username_key ON user_invitations (username);
