// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/model"
)

// TestSQLProviderUserInvitationClaimConcurrency verifies the atomic one-time claim is the linearization point for
// concurrent accepts: exactly one claim succeeds for a token while every other claim is rejected as not claimable.
func TestSQLProviderUserInvitationClaimConcurrency(t *testing.T) {
	provider := newTestSQLiteProvider(t)

	ctx := context.Background()

	require.NoError(t, provider.SchemaMigrate(ctx, true, SchemaLatest))

	now := time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)

	jti, err := uuid.NewRandom()
	require.NoError(t, err)

	invitation := model.NewUserInvitation(jti, "raceuser", "race@example.com", "admin", now, now.Add(time.Hour), model.NewIP(net.ParseIP("127.0.0.1")))
	require.NoError(t, provider.SaveUserInvitation(ctx, invitation))

	const workers = 16

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		success     int
		notClaim    int
		acceptedSet bool
		otherErr    []error
	)

	start := make(chan struct{})

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			claimed, claimErr := provider.ClaimUserInvitation(ctx, jti.String(), model.NewNullIP(net.ParseIP("127.0.0.1")), now)

			mu.Lock()
			defer mu.Unlock()

			switch {
			case claimErr == nil:
				success++

				if claimed != nil && claimed.AcceptedAt.Valid {
					acceptedSet = true
				}
			case errors.Is(claimErr, ErrUserInvitationNotClaimed):
				notClaim++
			default:
				otherErr = append(otherErr, claimErr)
			}
		}()
	}

	close(start)
	wg.Wait()

	assert.Empty(t, otherErr)
	assert.Equal(t, 1, success, "exactly one concurrent claim must succeed")
	assert.Equal(t, workers-1, notClaim)
	assert.True(t, acceptedSet)

	stored, err := provider.LoadUserInvitation(ctx, jti.String())
	require.NoError(t, err)
	assert.Equal(t, model.UserInvitationStatusAccepted, stored.Status(now))
	assert.True(t, stored.AcceptedAt.Valid)
}

// TestSQLProviderUserInvitationLifecycle covers expiry, revocation, listing, and deletion semantics.
func TestSQLProviderUserInvitationLifecycle(t *testing.T) {
	provider := newTestSQLiteProvider(t)

	ctx := context.Background()

	require.NoError(t, provider.SchemaMigrate(ctx, true, SchemaLatest))

	now := time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
	ip := model.NewNullIP(net.ParseIP("10.0.0.1"))

	// An expired invitation cannot be claimed even if the JWT layer were bypassed.
	expiredJTI, err := uuid.NewRandom()
	require.NoError(t, err)

	expired := model.NewUserInvitation(expiredJTI, "expired", "expired@example.com", "admin", now.Add(-2*time.Hour), now.Add(-time.Hour), model.NewIP(net.ParseIP("10.0.0.2")))
	require.NoError(t, provider.SaveUserInvitation(ctx, expired))

	_, err = provider.ClaimUserInvitation(ctx, expiredJTI.String(), ip, now)
	assert.ErrorIs(t, err, ErrUserInvitationNotClaimed)

	storedExpired, err := provider.LoadUserInvitation(ctx, expiredJTI.String())
	require.NoError(t, err)
	assert.Equal(t, model.UserInvitationStatusExpired, storedExpired.Status(now))

	// A pending invitation can be revoked and then can no longer be claimed or revoked again.
	revokeJTI, err := uuid.NewRandom()
	require.NoError(t, err)

	revocable := model.NewUserInvitation(revokeJTI, "revoke", "revoke@example.com", "admin", now, now.Add(time.Hour), model.NewIP(net.ParseIP("10.0.0.3")))
	require.NoError(t, provider.SaveUserInvitation(ctx, revocable))

	require.NoError(t, provider.RevokeUserInvitation(ctx, revokeJTI.String(), ip, now))

	_, err = provider.ClaimUserInvitation(ctx, revokeJTI.String(), ip, now)
	assert.ErrorIs(t, err, ErrUserInvitationNotClaimed)

	assert.ErrorIs(t, provider.RevokeUserInvitation(ctx, revokeJTI.String(), ip, now), ErrUserInvitationNotClaimed)

	storedRevoked, err := provider.LoadUserInvitation(ctx, revokeJTI.String())
	require.NoError(t, err)
	assert.Equal(t, model.UserInvitationStatusRevoked, storedRevoked.Status(now))

	// The latest-by-username lookup and the list ordering include both records.
	latest, err := provider.LoadLatestUserInvitationByUsername(ctx, "revoke")
	require.NoError(t, err)
	assert.Equal(t, revokeJTI.String(), latest.JTI.String())

	all, err := provider.LoadUserInvitations(ctx, 0)
	require.NoError(t, err)
	assert.Len(t, all, 2)
	assert.Equal(t, "revoke", all[0].Username, "newest first ordering")

	// Deletion by JTI and by username both work and deletion of a missing JTI is not an error.
	require.NoError(t, provider.DeleteUserInvitation(ctx, expiredJTI.String()))
	require.NoError(t, provider.DeleteUserInvitation(ctx, expiredJTI.String()))

	require.NoError(t, provider.DeleteUserInvitationsByUsername(ctx, "revoke"))

	_, err = provider.LoadUserInvitation(ctx, revokeJTI.String())
	assert.Error(t, err)

	all, err = provider.LoadUserInvitations(ctx, 0)
	require.NoError(t, err)
	assert.Empty(t, all)
}

// TestSQLProviderUserInvitationMissingRecord verifies lookups of unknown JTIs surface sql.ErrNoRows wrappers.
func TestSQLProviderUserInvitationMissingRecord(t *testing.T) {
	provider := newTestSQLiteProvider(t)

	ctx := context.Background()

	require.NoError(t, provider.SchemaMigrate(ctx, true, SchemaLatest))

	missing, err := uuid.NewRandom()
	require.NoError(t, err)

	_, err = provider.LoadUserInvitation(ctx, missing.String())
	assert.Error(t, err)

	_, err = provider.LoadLatestUserInvitationByUsername(ctx, "nobody")
	assert.Error(t, err)

	err = provider.RevokeUserInvitation(ctx, missing.String(), model.NewNullIP(net.ParseIP("127.0.0.1")), time.Now())
	assert.ErrorIs(t, err, ErrUserInvitationNotClaimed)
}
