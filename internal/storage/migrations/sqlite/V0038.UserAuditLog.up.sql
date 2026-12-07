CREATE TABLE IF NOT EXISTS user_audit_log (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    action VARCHAR(16) NOT NULL,
    admin VARCHAR(100) NOT NULL,
    target VARCHAR(100) NOT NULL,
    target_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    field VARCHAR(64) NOT NULL,
    old_summary TEXT NULL DEFAULT NULL,
    new_summary TEXT NULL DEFAULT NULL,
    remote_ip VARCHAR(39) NULL DEFAULT NULL
);

CREATE INDEX user_audit_log_target_idx ON user_audit_log (target, occurred_at, id);
CREATE INDEX user_audit_log_occurred_idx ON user_audit_log (occurred_at, id);
