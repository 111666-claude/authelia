// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/authelia/authelia/v4/internal/logging"
)

// ListByUsername returns owner readable information about every active, authenticated session of the given username
// for the cookie domain of this Strategy. Anonymous and unreadable records are skipped rather than failing the list,
// as neither represents a device the owner can act on. The session which made the request is marked current when its
// public identifier is known.
func (p *DefaultStrategy) ListByUsername(ctx context.Context, username, currentPublicID string) (infos []SessionInfo, err error) {
	ids, err := p.repository.GetIDsByUsername(ctx, p.issuer, username)
	if err != nil {
		return nil, fmt.Errorf("error occurred retrieving the sessions from backend: %w", err)
	}

	infos = make([]SessionInfo, 0, len(ids))

	for _, id := range ids {
		record, rerr := p.repository.Get(ctx, p.issuer, id)
		if rerr != nil {
			return nil, fmt.Errorf("error occurred retrieving a session from backend: %w", rerr)
		}

		if record == nil || len(record.GetSessionData()) == 0 {
			// A retained tombstone of a destroyed session, or a record which expired since the listing.
			continue
		}

		userSession := &UserSession{}

		if oerr := p.codec.Open(p.config.Domain, record, userSession); oerr != nil {
			logging.Logger().WithError(oerr).Warn("Skipping a session which could not be opened while listing the sessions of a user")

			continue
		}

		if userSession.Username != username || userSession.PublicID == "" {
			continue
		}

		infos = append(infos, p.newSessionInfo(*userSession, currentPublicID))
	}

	return infos, nil
}

// DestroyByPublicID removes the single session of the given username stored against the given public identifier for
// the cookie domain of this Strategy, including its authorization index so an authorization cookie can't resolve it
// again. It doesn't affect the cookies of any request and never touches another session. The username is always
// checked against the stored session so a user can never revoke a session which isn't theirs. It returns
// ErrSessionNotFound without writing anything when no live session of the user matches the identifier, which includes
// a session which expired, was already revoked, or was regenerated and therefore moved to a new identifier.
func (p *DefaultStrategy) DestroyByPublicID(ctx context.Context, username, publicID string) (err error) {
	if publicID == "" {
		return fmt.Errorf("error occurred destroying session: %w", ErrSessionNotFound)
	}

	record, err := p.repository.GetByPublicID(ctx, p.issuer, publicID)
	if err != nil {
		return fmt.Errorf("error occurred retrieving the session from backend: %w", err)
	}

	if record == nil || len(record.GetSessionData()) == 0 {
		return ErrSessionNotFound
	}

	userSession := &UserSession{}

	if err = p.codec.Open(p.config.Domain, record, userSession); err != nil {
		return fmt.Errorf("error occurred decoding the session: %w", err)
	}

	if userSession.Username != username || userSession.PublicID != publicID {
		return ErrSessionNotFound
	}

	sid := record.GetSessionSignature()

	if err = p.repository.Delete(ctx, p.issuer, sid, publicID, username); err != nil {
		return fmt.Errorf("error occurred deleting session from backend: %w", err)
	}

	_, aid := p.getAuthzValue(sid)

	if err = p.repository.Delete(ctx, p.authzIssuer, aid, getAuthzIndexPublicID(aid), ""); err != nil {
		return fmt.Errorf("error occurred deleting session authz index from backend: %w", err)
	}

	return nil
}

func (p *DefaultStrategy) newSessionInfo(userSession UserSession, currentPublicID string) (info SessionInfo) {
	info = SessionInfo{
		PublicID:     userSession.PublicID,
		CookieDomain: p.config.Domain,
		CreatedAt:    unixOrZero(userSession.CreatedAt),
		LastActivity: unixOrZero(userSession.LastActivity),
		Expires:      unixOrZero(userSession.Expires),
		Current:      currentPublicID != "" && userSession.PublicID == currentPublicID,
	}

	if userSession.Device != nil {
		info.Device = *userSession.Device
	} else {
		// Sessions which predate device capture, or which were created without a User-Agent header.
		info.Device = DeviceInfo{Browser: UnknownDevice, OperatingSystem: UnknownDevice, Platform: DevicePlatformDesktop}
	}

	return info
}

func unixOrZero(ts int64) time.Time {
	if ts == 0 {
		return time.Time{}
	}

	return time.Unix(ts, 0).UTC()
}

// ErrSessionNotFound is returned when no live session of the requesting user matches the public identifier a
// revocation targeted.
var ErrSessionNotFound = errors.New("session not found")

// DeviceContext is an optional interface a Context may implement to expose the User-Agent header of the request, which
// is captured as the device summary of a session when the session is first persisted. A Context which doesn't implement
// it simply leaves the device uncaptured, and the session lists as an unknown device.
type DeviceContext interface {
	Context

	// UserAgent returns the User-Agent header of the request.
	UserAgent() string
}

// captureDevice records the device which establishes an authenticated session and the time it was first persisted. The
// values are set only when the session has neither, so a session which is regenerated, refreshed, or saved again on the
// same device keeps its original creation time and device summary rather than taking those of a later request.
func (p *DefaultStrategy) captureDevice(ctx Context, session *UserSession) {
	if session.Username == "" || session.CreatedAt != 0 {
		return
	}

	session.CreatedAt = p.clock.Now().Unix()

	if dctx, ok := ctx.(DeviceContext); ok {
		device := ParseDeviceInfo(dctx.UserAgent())
		session.Device = &device
	}
}
