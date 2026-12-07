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

// CreateUserGroupMembership persists a new user/group membership row with version 1. A membership with a nil expiry
// is a permanent administrator granted membership; otherwise ExpiresAt is the instant after which the membership is
// no longer effective. A unique constraint on (username, group_name) rejects a duplicate grant.
func (p *SQLProvider) CreateUserGroupMembership(ctx context.Context, membership model.UserGroupMembership) (created model.UserGroupMembership, err error) {
	now := time.Now().UTC()

	if membership.CreatedAt.IsZero() {
		membership.CreatedAt = now
	}

	if membership.UpdatedAt.IsZero() {
		membership.UpdatedAt = now
	}

	membership.Version = 1

	var expiresAt sql.NullTime
	if membership.ExpiresAt != nil {
		expiresAt = sql.NullTime{Time: membership.ExpiresAt.UTC(), Valid: true}
	}

	result, err := p.conn(ctx).ExecContext(ctx, p.sqlInsertUserGroupMembership,
		membership.Username, membership.GroupName, expiresAt, membership.CreatedAt.UTC(), membership.UpdatedAt.UTC())
	if err != nil {
		if IsUniqueConstraintViolation(err) {
			return model.UserGroupMembership{}, fmt.Errorf("error creating user group membership for user '%s' and group '%s': %w",
				membership.Username, membership.GroupName, ErrGroupMembershipAlreadyExists)
		}

		return model.UserGroupMembership{}, fmt.Errorf("error creating user group membership for user '%s' and group '%s': %w",
			membership.Username, membership.GroupName, err)
	}

	var id int64

	if id, err = result.LastInsertId(); err != nil {
		return model.UserGroupMembership{}, fmt.Errorf("error retrieving the id of the created user group membership for user '%s' and group '%s': %w",
			membership.Username, membership.GroupName, err)
	}

	membership.ID = id

	loaded, err := p.LoadUserGroupMembership(ctx, membership.Username, membership.GroupName)
	if err != nil {
		return model.UserGroupMembership{}, err
	}

	return *loaded, nil
}

// LoadUserGroupMembership loads a single user/group membership row. It returns [ErrGroupMembershipNotFound] when no
// such row exists.
func (p *SQLProvider) LoadUserGroupMembership(ctx context.Context, username, group string) (membership *model.UserGroupMembership, err error) {
	membership = &model.UserGroupMembership{}

	var expiresAt sql.NullTime

	err = p.conn(ctx).QueryRowxContext(ctx, p.sqlSelectUserGroupMembership, username, group).Scan(
		&membership.ID,
		&membership.Username,
		&membership.GroupName,
		&expiresAt,
		&membership.Version,
		&membership.CreatedAt,
		&membership.UpdatedAt,
	)

	switch {
	case err == nil:
		if expiresAt.Valid {
			membership.ExpiresAt = &expiresAt.Time
		}

		return membership, nil
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("user group membership for user '%s' and group '%s' not found: %w", username, group, ErrGroupMembershipNotFound)
	default:
		return nil, fmt.Errorf("error retrieving user group membership for user '%s' and group '%s': %w", username, group, err)
	}
}

// LoadUserGroupMembershipsByUsername loads every membership row for the given user, including expired rows so
// administrators can inspect and renew them.
func (p *SQLProvider) LoadUserGroupMembershipsByUsername(ctx context.Context, username string) (memberships []model.UserGroupMembership, err error) {
	rows, err := p.conn(ctx).QueryxContext(ctx, p.sqlSelectUserGroupMembershipsByUsername, username)
	if err != nil {
		return nil, fmt.Errorf("error retrieving user group memberships for user '%s': %w", username, err)
	}

	defer rows.Close()

	for rows.Next() {
		var (
			membership model.UserGroupMembership
			expiresAt  sql.NullTime
		)

		if err = rows.Scan(&membership.ID, &membership.Username, &membership.GroupName, &expiresAt,
			&membership.Version, &membership.CreatedAt, &membership.UpdatedAt); err != nil {
			return nil, fmt.Errorf("error scanning user group membership for user '%s': %w", username, err)
		}

		if expiresAt.Valid {
			membership.ExpiresAt = &expiresAt.Time
		}

		memberships = append(memberships, membership)
	}

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating user group memberships for user '%s': %w", username, err)
	}

	return memberships, nil
}

// LoadActiveGroupNamesByUsername returns the names of the groups with a membership row for the user which are
// permanent or have not yet expired at now. It is the storage half of the effective group set overlay used by the
// authentication and OIDC claim paths.
func (p *SQLProvider) LoadActiveGroupNamesByUsername(ctx context.Context, username string, now time.Time) (groups []string, err error) {
	rows, err := p.conn(ctx).QueryxContext(ctx, p.sqlSelectActiveUserGroupNamesByUsername, username, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("error retrieving active user group memberships for user '%s': %w", username, err)
	}

	defer rows.Close()

	for rows.Next() {
		var group string

		if err = rows.Scan(&group); err != nil {
			return nil, fmt.Errorf("error scanning active user group membership for user '%s': %w", username, err)
		}

		groups = append(groups, group)
	}

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating active user group memberships for user '%s': %w", username, err)
	}

	return groups, nil
}

// RenewUserGroupMembership conditionally extends or changes the expiry of a membership. The update only applies when
// the persisted version still equals expectedVersion, which makes concurrent renewals race-safe: exactly one
// renewal with a given version succeeds. A zero-row update is reported as [ErrGroupMembershipVersionConflict] when
// the row exists with another version and [ErrGroupMembershipNotFound] when it does not exist. The returned row
// carries the new version.
func (p *SQLProvider) RenewUserGroupMembership(ctx context.Context, username, group string, expectedVersion int, expiresAt *time.Time, now time.Time) (updated model.UserGroupMembership, err error) {
	var expiry sql.NullTime
	if expiresAt != nil {
		expiry = sql.NullTime{Time: expiresAt.UTC(), Valid: true}
	}

	result, err := p.conn(ctx).ExecContext(ctx, p.sqlRenewUserGroupMembership,
		expiry, now.UTC(), username, group, expectedVersion)
	if err != nil {
		return model.UserGroupMembership{}, fmt.Errorf("error renewing user group membership for user '%s' and group '%s': %w",
			username, group, err)
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return model.UserGroupMembership{}, fmt.Errorf("error determining affected rows while renewing user group membership for user '%s' and group '%s': %w",
			username, group, err)
	}

	if affected == 0 {
		if _, loadErr := p.LoadUserGroupMembership(ctx, username, group); loadErr != nil {
			return model.UserGroupMembership{}, loadErr
		}

		return model.UserGroupMembership{}, fmt.Errorf("renewal of user group membership for user '%s' and group '%s' with version %d conflicted: %w",
			username, group, expectedVersion, ErrGroupMembershipVersionConflict)
	}

	loaded, err := p.LoadUserGroupMembership(ctx, username, group)
	if err != nil {
		return model.UserGroupMembership{}, err
	}

	return *loaded, nil
}

// DeleteUserGroupMembership removes the overlay membership row for a specific user and group. It never touches the
// authentication backend's own groups, so a same named static or permanent backend membership is unaffected.
func (p *SQLProvider) DeleteUserGroupMembership(ctx context.Context, username, group string) (err error) {
	result, err := p.conn(ctx).ExecContext(ctx, p.sqlDeleteUserGroupMembership, username, group)
	if err != nil {
		return fmt.Errorf("error deleting user group membership for user '%s' and group '%s': %w", username, group, err)
	}

	if err = checkSingleUpdateResult(result); err != nil {
		if errors.Is(err, ErrNoRowsAffected) {
			return fmt.Errorf("user group membership for user '%s' and group '%s' not found: %w", username, group, ErrGroupMembershipNotFound)
		}

		return fmt.Errorf("error deleting user group membership for user '%s' and group '%s': %w", username, group, err)
	}

	return nil
}

// DeleteUserGroupMembershipsByUsername removes every overlay membership row of a user, used when the user itself is
// deleted. Backend groups are managed by the authentication backend deletion path.
func (p *SQLProvider) DeleteUserGroupMembershipsByUsername(ctx context.Context, username string) (err error) {
	if _, err = p.conn(ctx).ExecContext(ctx, p.sqlDeleteUserGroupMembershipsByUsername, username); err != nil {
		return fmt.Errorf("error deleting user group memberships for user '%s': %w", username, err)
	}

	return nil
}
