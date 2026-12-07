// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package model

import "time"

// UserGroupMembership is an administrator granted membership of a specific user in a specific group which may carry
// an optional expiry. It is persisted in the storage provider as an additive overlay over the groups supplied by the
// authentication backend (the file database or LDAP); cancelling or expiring a membership therefore never removes a
// same named group granted by the static backend rules.
//
// Version is the optimistic concurrency token for the row: every renewal must present the version it observed and a
// conditional update only succeeds when the row still carries that version.
type UserGroupMembership struct {
	ID        int64      `json:"id"`
	Username  string     `json:"username"`
	GroupName string     `json:"group"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Version   int        `json:"version"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// Active reports whether the membership is effective at the given instant. A nil expiry denotes a permanent
// administrator granted membership which never expires.
func (m UserGroupMembership) Active(now time.Time) bool {
	if m.ExpiresAt == nil {
		return true
	}

	return m.ExpiresAt.After(now)
}
