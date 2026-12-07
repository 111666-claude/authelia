// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/authelia/authelia/v4/internal/model"
)

// defaultUserInvitationsLimit is the maximum number of invitations returned by the administrative list endpoint when
// no explicit limit is supplied.
const defaultUserInvitationsLimit = 500

// SaveUserInvitation saves a one-time user invitation record to the storage provider.
func (p *SQLProvider) SaveUserInvitation(ctx context.Context, invitation model.UserInvitation) (err error) {
	if _, err = p.conn(ctx).ExecContext(ctx, p.sqlInsertUserInvitation,
		invitation.JTI, invitation.Username, invitation.Email, invitation.CreatedBy,
		invitation.CreatedAt, invitation.ExpiresAt, invitation.IssuedIP); err != nil {
		return fmt.Errorf("error inserting user invitation for user '%s' with uuid '%s': %w", invitation.Username, invitation.JTI, err)
	}

	return nil
}

// LoadUserInvitation loads a user invitation by its token JTI without applying any lifecycle validation.
func (p *SQLProvider) LoadUserInvitation(ctx context.Context, jti string) (invitation *model.UserInvitation, err error) {
	invitation = &model.UserInvitation{}

	if err = p.conn(ctx).GetContext(ctx, invitation, p.sqlSelectUserInvitation, jti); err != nil {
		return nil, fmt.Errorf("error selecting user invitation with jti '%s': %w", jti, err)
	}

	return invitation, nil
}

// LoadLatestUserInvitationByUsername loads the most recently created invitation for a username.
func (p *SQLProvider) LoadLatestUserInvitationByUsername(ctx context.Context, username string) (invitation *model.UserInvitation, err error) {
	invitation = &model.UserInvitation{}

	if err = p.conn(ctx).GetContext(ctx, invitation, p.sqlSelectLatestUserInvitationByUsername, username); err != nil {
		return nil, fmt.Errorf("error selecting the latest user invitation for user '%s': %w", username, err)
	}

	return invitation, nil
}

// LoadUserInvitations loads up to limit invitations ordered by newest first.
func (p *SQLProvider) LoadUserInvitations(ctx context.Context, limit int) (invitations []model.UserInvitation, err error) {
	if limit <= 0 {
		limit = defaultUserInvitationsLimit
	}

	invitations = make([]model.UserInvitation, 0)

	if err = p.conn(ctx).SelectContext(ctx, &invitations, p.sqlSelectUserInvitations, limit); err != nil {
		return nil, fmt.Errorf("error selecting user invitations: %w", err)
	}

	return invitations, nil
}

// ClaimUserInvitation atomically marks the invitation identified by jti as accepted at now. The conditional update
// is the linearization point for concurrent accepts: exactly one caller affects the row. A serialization failure is
// retried because a busy/lock error means the statement was not applied and the conditional claim remains safe to
// re-attempt; after the row is claimed the retry affects zero rows and returns ErrUserInvitationNotClaimed.
func (p *SQLProvider) ClaimUserInvitation(ctx context.Context, jti string, ip model.NullIP, now time.Time) (invitation *model.UserInvitation, err error) {
	var result sql.Result

	for attempt := 0; attempt < userInvitationClaimMaxAttempts; attempt++ {
		if result, err = p.conn(ctx).ExecContext(ctx, p.sqlClaimUserInvitation, now, ip, jti, now); err == nil {
			break
		}

		if !IsSerializationFailure(err) || attempt == userInvitationClaimMaxAttempts-1 {
			return nil, fmt.Errorf("error claiming user invitation with jti '%s': %w", jti, err)
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * userInvitationClaimRetryDelay):
		}
	}

	if err = checkSingleUpdateResult(result); err != nil {
		if errors.Is(err, ErrNoRowsAffected) {
			return nil, fmt.Errorf("%w: jti '%s'", ErrUserInvitationNotClaimed, jti)
		}

		return nil, fmt.Errorf("error claiming user invitation with jti '%s': %w", jti, err)
	}

	if invitation, err = p.LoadUserInvitation(ctx, jti); err != nil {
		return nil, err
	}

	return invitation, nil
}

// RevokeUserInvitation marks a pending invitation as revoked.
func (p *SQLProvider) RevokeUserInvitation(ctx context.Context, jti string, ip model.NullIP, now time.Time) (err error) {
	var result sql.Result

	if result, err = p.conn(ctx).ExecContext(ctx, p.sqlRevokeUserInvitation, now, ip, jti); err != nil {
		return fmt.Errorf("error revoking user invitation with jti '%s': %w", jti, err)
	}

	if err = checkSingleUpdateResult(result); err != nil {
		if errors.Is(err, ErrNoRowsAffected) {
			return fmt.Errorf("%w: jti '%s'", ErrUserInvitationNotClaimed, jti)
		}

		return fmt.Errorf("error revoking user invitation with jti '%s': %w", jti, err)
	}

	return nil
}

// DeleteUserInvitation deletes a single invitation record by its JTI. Deleting a missing record is not an error so
// it can be used for rollback after a failed email delivery.
func (p *SQLProvider) DeleteUserInvitation(ctx context.Context, jti string) (err error) {
	if _, err = p.conn(ctx).ExecContext(ctx, p.sqlDeleteUserInvitation, jti); err != nil {
		return fmt.Errorf("error deleting user invitation with jti '%s': %w", jti, err)
	}

	return nil
}

// DeleteUserInvitationsByUsername deletes every invitation record for a specific user.
func (p *SQLProvider) DeleteUserInvitationsByUsername(ctx context.Context, username string) (err error) {
	if _, err = p.conn(ctx).ExecContext(ctx, p.sqlDeleteUserInvitationsByUsername, username); err != nil {
		return fmt.Errorf("error deleting user invitations for user '%s': %w", username, err)
	}

	return nil
}

const (
	userInvitationClaimMaxAttempts = 5
	userInvitationClaimRetryDelay  = 10 * time.Millisecond
)
