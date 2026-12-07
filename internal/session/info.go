// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import "time"

// SessionInfo is the owner readable description of one of the active sessions of a user. It never exposes the
// identifier the session is stored against, only the random public identifier the owner references it with, which
// can't be used to derive the session cookie.
type SessionInfo struct {
	// PublicID is the random, unguessable identifier the owner references the session with. It changes when the session
	// is regenerated, so a revocation against a stale identifier never matches a session which has since moved.
	PublicID string `json:"id"`

	// CookieDomain is the configured session cookie domain the session is scoped to.
	CookieDomain string `json:"cookie_domain"`

	// Device is the summary derived from the User-Agent header the device presented when the session was created.
	Device DeviceInfo `json:"device"`

	// CreatedAt is when the session was first established.
	CreatedAt time.Time `json:"created_at"`

	// LastActivity is the most recent time an authenticated request was recorded against the session.
	LastActivity time.Time `json:"last_activity"`

	// Expires is when the session expires. A zero value indicates a session which doesn't expire.
	Expires time.Time `json:"expires,omitempty"`

	// Current is true for the session which made the request that produced the list, so the owner can tell the device
	// they are using from the others.
	Current bool `json:"current"`
}
