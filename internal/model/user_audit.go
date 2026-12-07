// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"database/sql"
	"time"
)

// UserAuditAction is the action an administrator performed on a user which produced an audit event.
type UserAuditAction string

const (
	// UserAuditActionCreate is the UserAuditAction for the creation of a user.
	UserAuditActionCreate UserAuditAction = "create"

	// UserAuditActionModify is the UserAuditAction for a modification of one or more fields of a user.
	UserAuditActionModify UserAuditAction = "modify"

	// UserAuditActionDelete is the UserAuditAction for the deletion of a user.
	UserAuditActionDelete UserAuditAction = "delete"

	// UserAuditActionPasswordChange is the UserAuditAction for an administrator changing the password of a user. The
	// secret itself is never part of the event.
	UserAuditActionPasswordChange UserAuditAction = "password_change"
)

// UserAuditEvent is a single persisted administrator user change audit event. Rows are immutable: a failed operation
// is never inserted, and inserted rows are only deleted once their retention period elapses or anonymized when their
// target user is deleted. Neither passwords nor tokens are ever represented on this model.
type UserAuditEvent struct {
	ID            int64           `db:"id" json:"id"`
	OccurredAt    time.Time       `db:"occurred_at" json:"occurred_at"`
	Action        UserAuditAction `db:"action" json:"action"`
	Admin         string          `db:"admin" json:"admin"`
	Target        string          `db:"target" json:"target"`
	TargetDeleted bool            `db:"target_deleted" json:"target_deleted"`
	Field         string          `db:"field" json:"field"`
	OldSummary    sql.NullString  `db:"old_summary" json:"old_summary"`
	NewSummary    sql.NullString  `db:"new_summary" json:"new_summary"`
	RemoteIP      NullIP          `db:"remote_ip" json:"remote_ip"`
}

// UserAuditEventCursor is the stable, opaque pagination position of a UserAuditEvent list. It encodes the ordered
// (occurred_at, id) pair of the last event returned, so paging is unaffected by rows inserted while a client pages.
type UserAuditEventCursor struct {
	OccurredAt time.Time `json:"occurred_at"`
	ID         int64     `json:"id"`
}

// UserAuditEventFilter narrows the audit events returned by a query. The zero value returns every event.
type UserAuditEventFilter struct {
	Target string
	Admin  string
	Action UserAuditAction
	Limit  int
	Cursor *UserAuditEventCursor
}
