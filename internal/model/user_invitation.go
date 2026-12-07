// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// UserInvitation statuses.
const (
	// UserInvitationStatusPending is an invitation which has not been accepted, revoked, or expired.
	UserInvitationStatusPending = "pending"
	// UserInvitationStatusAccepted is an invitation whose one-time token was used to activate the account.
	UserInvitationStatusAccepted = "accepted"
	// UserInvitationStatusRevoked is an invitation which was revoked by an administrator or the recipient.
	UserInvitationStatusRevoked = "revoked"
	// UserInvitationStatusExpired is an invitation whose validity period elapsed before it was accepted.
	UserInvitationStatusExpired = "expired"
)

// NewUserInvitation creates a new UserInvitation record for a pending user account. The JTI is the unique identifier
// of the one-time token and the expiry is derived from the configured invitation lifespan.
func NewUserInvitation(jti uuid.UUID, username, email, createdBy string, issuedAt, expiresAt time.Time, issuedIP IP) (invitation UserInvitation) {
	return UserInvitation{
		JTI:       jti,
		Username:  username,
		Email:     email,
		CreatedBy: createdBy,
		CreatedAt: issuedAt,
		ExpiresAt: expiresAt,
		IssuedIP:  issuedIP,
	}
}

// UserInvitation represents a one-time invitation which allows a pending user account to set its initial password
// and become active. The token itself is a signed JWT whose JTI is the JTI of this record.
type UserInvitation struct {
	ID         int          `db:"id"`
	JTI        uuid.UUID    `db:"jti"`
	Username   string       `db:"username"`
	Email      string       `db:"email"`
	CreatedBy  string       `db:"created_by"`
	CreatedAt  time.Time    `db:"created_at"`
	ExpiresAt  time.Time    `db:"expires_at"`
	IssuedIP   IP           `db:"issued_ip"`
	AcceptedAt sql.NullTime `db:"accepted_at"`
	AcceptedIP NullIP       `db:"accepted_ip"`
	RevokedAt  sql.NullTime `db:"revoked_at"`
	RevokedIP  NullIP       `db:"revoked_ip"`
}

// Status returns the lifecycle status of the invitation relative to now. Accepted and revoked take precedence over
// expiry because those are terminal states recorded explicitly.
func (i UserInvitation) Status(now time.Time) string {
	switch {
	case i.AcceptedAt.Valid:
		return UserInvitationStatusAccepted
	case i.RevokedAt.Valid:
		return UserInvitationStatusRevoked
	case !i.ExpiresAt.IsZero() && !i.ExpiresAt.After(now):
		return UserInvitationStatusExpired
	default:
		return UserInvitationStatusPending
	}
}

// IsActive returns true when the invitation can still be accepted at now.
func (i UserInvitation) IsActive(now time.Time) bool {
	return i.Status(now) == UserInvitationStatusPending
}
