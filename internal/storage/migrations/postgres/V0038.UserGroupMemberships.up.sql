CREATE TABLE IF NOT EXISTS user_group_memberships (
    id SERIAL CONSTRAINT user_group_memberships_pkey PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    group_name VARCHAR(100) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NULL DEFAULT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX user_group_memberships_user_group_key ON user_group_memberships (username, group_name);

CREATE INDEX user_group_memberships_expires_at ON user_group_memberships (expires_at);
