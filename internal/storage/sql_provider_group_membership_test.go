// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/model"
)

func newGroupMembershipTestProvider(t *testing.T) *SQLiteProvider {
	t.Helper()

	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.StartupCheck())
	t.Cleanup(func() {
		_ = provider.Close()
	})

	return provider
}

func futureTime(d time.Duration) *time.Time {
	t := time.Now().UTC().Add(d)
	return &t
}

func TestSQLProviderUserGroupMembershipLifecycle(t *testing.T) {
	ctx := context.Background()
	provider := newGroupMembershipTestProvider(t)

	expiry := futureTime(time.Hour)

	created, err := provider.CreateUserGroupMembership(ctx, model.UserGroupMembership{
		Username:  "auditor",
		GroupName: "review",
		ExpiresAt: expiry,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, created.Version)
	assert.Equal(t, "auditor", created.Username)
	assert.Equal(t, "review", created.GroupName)
	require.NotNil(t, created.ExpiresAt)
	assert.WithinDuration(t, *expiry, *created.ExpiresAt, time.Second)
	assert.NotZero(t, created.ID)

	// Duplicate grant for the same user/group is rejected by the unique index.
	_, err = provider.CreateUserGroupMembership(ctx, model.UserGroupMembership{Username: "auditor", GroupName: "review"})
	require.ErrorIs(t, err, ErrGroupMembershipAlreadyExists)

	loaded, err := provider.LoadUserGroupMembership(ctx, "auditor", "review")
	require.NoError(t, err)
	assert.Equal(t, created.ID, loaded.ID)
	assert.Equal(t, 1, loaded.Version)

	// A permanent overlay row (nil expiry) is created for a second user.
	permanent, err := provider.CreateUserGroupMembership(ctx, model.UserGroupMembership{Username: "staff", GroupName: "review"})
	require.NoError(t, err)
	assert.Nil(t, permanent.ExpiresAt)

	all, err := provider.LoadUserGroupMembershipsByUsername(ctx, "auditor")
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "review", all[0].GroupName)

	// Active name filtering: the future grant and the permanent grant are active.
	active, err := provider.LoadActiveGroupNamesByUsername(ctx, "auditor", time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, []string{"review"}, active)

	activeStaff, err := provider.LoadActiveGroupNamesByUsername(ctx, "staff", time.Now().UTC().Add(24*365*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, []string{"review"}, activeStaff)

	// Renewal with the observed version bumps the version and moves the expiry.
	newExpiry := futureTime(2 * time.Hour)
	renewed, err := provider.RenewUserGroupMembership(ctx, "auditor", "review", 1, newExpiry, time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, 2, renewed.Version)
	assert.WithinDuration(t, *newExpiry, *renewed.ExpiresAt, time.Second)

	// A renewal presenting a stale version conflicts.
	_, err = provider.RenewUserGroupMembership(ctx, "auditor", "review", 1, futureTime(3*time.Hour), time.Now().UTC())
	require.ErrorIs(t, err, ErrGroupMembershipVersionConflict)

	// A renewal of a missing row is not found.
	_, err = provider.RenewUserGroupMembership(ctx, "ghost", "review", 1, futureTime(time.Hour), time.Now().UTC())
	require.ErrorIs(t, err, ErrGroupMembershipNotFound)

	// Expired rows are excluded from the active set but still listed for inspection/renewal.
	expired := time.Now().UTC().Add(-time.Minute)
	_, err = provider.RenewUserGroupMembership(ctx, "auditor", "review", 2, &expired, time.Now().UTC())
	require.NoError(t, err)

	activeAfterExpiry, err := provider.LoadActiveGroupNamesByUsername(ctx, "auditor", time.Now().UTC())
	require.NoError(t, err)
	assert.Empty(t, activeAfterExpiry)

	listedAfterExpiry, err := provider.LoadUserGroupMembershipsByUsername(ctx, "auditor")
	require.NoError(t, err)
	require.Len(t, listedAfterExpiry, 1)
	assert.Equal(t, 3, listedAfterExpiry[0].Version)
	assert.False(t, listedAfterExpiry[0].Active(time.Now().UTC()))

	// Cancellation removes only the overlay row.
	require.NoError(t, provider.DeleteUserGroupMembership(ctx, "auditor", "review"))
	_, err = provider.LoadUserGroupMembership(ctx, "auditor", "review")
	require.ErrorIs(t, err, ErrGroupMembershipNotFound)

	// Cancelling again reports not found.
	err = provider.DeleteUserGroupMembership(ctx, "auditor", "review")
	require.ErrorIs(t, err, ErrGroupMembershipNotFound)

	// Deleting every membership of a user removes the permanent row too.
	require.NoError(t, provider.DeleteUserGroupMembershipsByUsername(ctx, "staff"))
	staffRows, err := provider.LoadUserGroupMembershipsByUsername(ctx, "staff")
	require.NoError(t, err)
	assert.Empty(t, staffRows)
}

func TestSQLProviderUserGroupMembershipConcurrentRenewals(t *testing.T) {
	ctx := context.Background()
	provider := newGroupMembershipTestProvider(t)

	_, err := provider.CreateUserGroupMembership(ctx, model.UserGroupMembership{
		Username:  "auditor",
		GroupName: "review",
		ExpiresAt: futureTime(time.Hour),
	})
	require.NoError(t, err)

	const workers = 2

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
		conflicts int
		otherErrs []error
	)

	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			expiry := futureTime(time.Duration(30+i*30) * time.Second)

			_, renewErr := provider.RenewUserGroupMembership(ctx, "auditor", "review", 1, expiry, time.Now().UTC())

			mu.Lock()
			defer mu.Unlock()

			switch {
			case renewErr == nil:
				successes++
			case errors.Is(renewErr, ErrGroupMembershipVersionConflict):
				conflicts++
			default:
				otherErrs = append(otherErrs, renewErr)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	require.Empty(t, otherErrs, "concurrent renewals must only succeed or hit the version conflict")
	assert.Equal(t, 1, successes, "exactly one concurrent renewal with version 1 must win")
	assert.Equal(t, 1, conflicts, "the losing renewal must receive a version conflict")

	loaded, err := provider.LoadUserGroupMembership(ctx, "auditor", "review")
	require.NoError(t, err)
	assert.Equal(t, 2, loaded.Version, "the winner's conditional update must have advanced the version exactly once")

	// The winner's new version is usable for a follow-up renewal.
	renewed, err := provider.RenewUserGroupMembership(ctx, "auditor", "review", loaded.Version, futureTime(2*time.Hour), time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, 3, renewed.Version)
}

func TestSQLProviderUserGroupMembershipMigrationV0038(t *testing.T) {
	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.SchemaMigrate(context.Background(), true, 37))

	// The V0038 table does not exist before the migration.
	_, err := provider.db.ExecContext(context.Background(), "SELECT count(*) FROM user_group_memberships")
	require.Error(t, err)

	require.NoError(t, provider.SchemaMigrate(context.Background(), true, 38))

	_, err = provider.db.ExecContext(context.Background(), `
		INSERT INTO user_group_memberships (username, group_name, expires_at, version)
		VALUES ('migrated', 'review', NULL, 1)`)
	require.NoError(t, err)

	require.NoError(t, provider.SchemaMigrate(context.Background(), false, 37))

	_, err = provider.db.ExecContext(context.Background(), "SELECT count(*) FROM user_group_memberships")
	require.Error(t, err)
}
